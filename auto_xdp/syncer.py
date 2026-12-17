"""Sync orchestration: one-shot, event-driven, and periodic reconciliation."""
from __future__ import annotations

import logging
import os
import signal
import time
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from auto_xdp import config as cfg, module_control
from auto_xdp.admin import config_file, module_runtime
from auto_xdp.backends import NftablesBackend, PortBackend, XdpBackend
from auto_xdp.bpf import syncookie
from auto_xdp.config import apply_toml_config, load_toml_config
from auto_xdp.state import ApplyResult, DesiredState
from auto_xdp.discovery.listener_check import ListenerCheck, listening_sockets
from auto_xdp.discovery.listeners import DiscoveryError, container_listing_refresh_in, get_listening_ports
from auto_xdp.discovery.notifications import NotificationReceiver
from auto_xdp.policy import resolve_desired_state

log = logging.getLogger(__name__)

TOML_CONFIG_PATH = cfg.TOML_CONFIG_PATH
BACKEND_AUTO = cfg.BACKEND_AUTO
BACKEND_XDP = cfg.BACKEND_XDP
BACKEND_NFTABLES = cfg.BACKEND_NFTABLES
TRUSTED_SRC_IPS = cfg.TRUSTED_SRC_IPS

# Cap debounce so a continuous burst of proc events can't keep deferring sync.
# Without this, busy systems (containers, cron storms) never see a quiet window
# longer than DEBOUNCE_SECONDS and sync stalls for tens of seconds.
DEBOUNCE_MAX_WAIT_SECONDS = 1.0
# A full discovery/reconcile is the safety net for missed proc/socket events.
# Event-triggered reconciles also perform a full discovery, so this interval is
# the maximum time the daemon may go without re-reading the system state.
FULL_RECONCILE_INTERVAL_SECONDS = 30.0
# How often the socket tables are read for listeners that came or went with
# no event of their own (a late UDP bind, any listener under nftables). A
# listener counts after two readings, so it is noticed within two intervals
# (ListenerCheck spaces out reconciles it requests back to back).
LISTENER_CHECK_INTERVAL_SECONDS = 1.0
# A reconcile that failed or could not be confirmed is retried on its own, at
# first after the debounce delay and then with doubling pauses up to the full
# reconcile interval. Discovery events and reloads still sync immediately.
APPLY_RETRY_MIN_SECONDS = 1.0
APPLY_RETRY_MAX_SECONDS = FULL_RECONCILE_INTERVAL_SECONDS
# `nft flush ruleset` (e.g. restarting nftables.service) removes the conntrack
# activation table the XDP data path depends on; re-check it this often, and
# back off up to the maximum while the check itself keeps failing.
CONNTRACK_CHECK_INTERVAL_SECONDS = 5.0
CONNTRACK_CHECK_MAX_INTERVAL_SECONDS = 300.0


def observe_system_state(*, config: cfg.ConfigSnapshot | None = None):
    return get_listening_ports(config=config)


def _reload_config(config_path: str) -> bool:
    """Reload config without disturbing the last known-good configuration."""
    try:
        apply_toml_config(load_toml_config(config_path, strict=True))
    except Exception as exc:
        log.error("Configuration reload failed; retaining previous configuration: %s", exc)
        return False
    return True


def sync_once(
    backend: PortBackend | None,
    dry_run: bool,
    mode: str | None = None,
    explain: bool = False,
    *,
    config: cfg.ConfigSnapshot | None = None,
) -> dict[str, object]:
    started = time.monotonic()
    if config is None:
        config = cfg.snapshot_config()
    observed = observe_system_state(config=config)
    desired = resolve_desired_state(observed, config=config)
    result = None
    effective_mode = mode or config.POLICY_MODE
    if effective_mode not in {"observe", "audit", "enforce"}:
        raise ValueError(f"Unsupported policy mode: {effective_mode}")
    if explain or desired.exposure_decisions:
        for decision in desired.exposure_decisions:
            endpoint = decision.endpoint
            message = (
                "exposure %s %s/%s %s:%d subject=%s attribution=%s zone=%s reason=%s%s"
                % (
                decision.action.upper(), endpoint.protocol, endpoint.bind_scope,
                endpoint.host_address, endpoint.host_port,
                decision.subject or endpoint.subject or "unknown",
                endpoint.attribution_state, endpoint.ingress_zone, decision.reason,
                f" profile={decision.protection_profile}" if decision.protection_profile else "",
                )
            )
            if explain:
                print(message)
            else:
                log.info(message)
    if effective_mode in {"observe", "audit"}:
        if effective_mode == "audit":
            log.info(
                "exposure audit: %d endpoint(s), %d authorized",
                len(desired.exposure_decisions),
                sum(item.action == "allow" for item in desired.exposure_decisions),
            )
    else:
        if backend is None:
            raise RuntimeError("an enforcement backend is required in enforce mode")
        result = backend.reconcile(desired, dry_run, observed)
        backend.last_apply_result = result
        if isinstance(result, ApplyResult):
            for failure in result.failures:
                log.error("Apply failed stage=%s resource=%s operation=%s reason=%s",
                          failure.operation.stage, failure.operation.resource,
                          failure.operation.operation, failure.reason)
            for endpoint_key, reason in result.blocked_endpoints.items():
                log.warning("Endpoint target blocked %s: %s", endpoint_key, reason)
            for endpoint_key, reason in result.deferred_endpoints.items():
                log.info("Endpoint target deferred %s: %s", endpoint_key, reason)
            for resource, reason in result.unconfirmed.items():
                log.warning("Applied state unconfirmed %s: %s", resource, reason)
    elapsed = time.monotonic() - started
    log.info(
        "reconciliation mode=%s elapsed_ms=%.3f endpoints=%d authorized_endpoints=%d",
        effective_mode, elapsed * 1000, len(desired.exposure_decisions),
        sum(policy.allow for policy in desired.endpoint_policies.values()),
    )
    return {
        "mode": effective_mode,
        "elapsed_seconds": elapsed,
        "config": config,
        "apply_result": result,
        "observed": observed,
        "desired": desired,
    }


def _confirm_module_update(report: dict[str, object]) -> None:
    result = report.get("apply_result")
    if not isinstance(result, ApplyResult) or not result.successful or result.applied is None:
        reason = "policy reconciliation failed"
        if isinstance(result, ApplyResult):
            reason = next(iter(result.unconfirmed.values()), None) or (
                result.failures[0].reason if result.failures else
                next(iter(result.blocked_endpoints.values()), reason))
        raise RuntimeError(reason)
    for resource in ("sync_run_cfg", "runtime_config", "_tcp_policy_map"):
        if result.applied.evidence.get(resource) != "confirmed":
            raise RuntimeError(f"Missing kernel readback for {resource}")


def _update_syncookie(
    backend: XdpBackend, config_path: Path, revision: str, pin_dir: Path,
    reconcile: Callable[[cfg.ConfigSnapshot], dict[str, object]],
    retry: Callable[[], None],
) -> str:
    """Apply only this revision's SYN Cookie settings on the watch thread."""
    live = cfg.snapshot_config()
    if live.POLICY_MODE != "enforce" or Path(live.BPF_PIN_DIR).resolve() != pin_dir:
        raise RuntimeError("The selected XDP policy is not active")
    if backend.is_stale():
        retry()
        raise RuntimeError("The selected XDP generation is no longer active")
    document = config_file.read_snapshot(config_path)
    if document.revision != revision:
        raise RuntimeError("Configuration changed before activation. Reload the settings and retry")
    section = document.data.get("modules", {}).get("syncookie", {})
    candidate = cfg.syncookie_candidate(live, section)
    binding = module_runtime.syncookie_binding(pin_dir)
    if binding is None or syncookie._read_sysctl() != 1:
        raise RuntimeError("SYN Cookie programs or sysctl are no longer ready")
    ready, reason = syncookie.probe_reqsk_handoff_environment()
    if not ready:
        raise RuntimeError(reason)

    try:
        _confirm_module_update(reconcile(candidate))
        if backend.is_stale() or module_runtime.syncookie_binding(pin_dir) != binding:
            raise RuntimeError("SYN Cookie programs changed during activation")
        # The file lock is only needed for publication. Never hold it while
        # doing discovery, taking handler locks or waiting for the kernel.
        try:
            with config_file.checked_revision(document.path, revision):
                cfg.publish_syncookie(candidate)
        except config_file.ConfigConflictError as conflict:
            raise RuntimeError("Configuration changed during activation. Reload the settings and retry") from conflict
    except Exception as error:
        # An unsuccessful round may already have written some policy maps.
        # Keep the previous live snapshot, including any CLI-only overrides.
        try:
            if backend.is_stale():
                raise RuntimeError("the active XDP generation changed")
            _confirm_module_update(reconcile(live))
        except Exception as rollback:
            retry()
            raise RuntimeError(f"{error}. Previous policy could not be confirmed ({rollback}). Retry scheduled") from error
        raise RuntimeError(f"{error}. Previous live policy restored") from error
    return f"SYN Cookie parameters updated live (XDP {binding[0]}, TC {binding[1]})."


def _format_backend_status(status) -> str:
    return status.format_message()


def _probe_backend(backend_cls: type[PortBackend]):
    status = backend_cls.probe()
    if status.available:
        return status
    log.warning("%s backend unavailable (%s).", status.name, _format_backend_status(status))
    return status


def open_backend(name: str) -> PortBackend:
    if cfg.ICMP_REPLY_ENABLED:
        if name == BACKEND_NFTABLES:
            raise RuntimeError("ICMP Echo Reply protection requires the XDP backend")
        if name == BACKEND_AUTO:
            name = BACKEND_XDP
    if name == BACKEND_XDP:
        status = XdpBackend.probe()
        if not status.available:
            raise RuntimeError(_format_backend_status(status))
        return XdpBackend()
    if name == BACKEND_NFTABLES:
        status = NftablesBackend.probe()
        if not status.available:
            raise RuntimeError(_format_backend_status(status))
        return NftablesBackend()
    if name != BACKEND_AUTO:
        raise RuntimeError(f"Unsupported backend: {name}")

    xdp_status = _probe_backend(XdpBackend)
    if xdp_status.available:
        backend: PortBackend = XdpBackend()
        log.info("Backend selected: xdp")
        return backend

    nft_status = _probe_backend(NftablesBackend)
    if not nft_status.available:
        raise RuntimeError(_format_backend_status(nft_status))
    backend = NftablesBackend()
    log.info("Backend selected: nftables")
    return backend


def watch(
    dry_run: bool,
    backend_name: str,
    config_path: str = TOML_CONFIG_PATH,
    cli_trusted_ips: dict[str, str] | None = None,
    cli_log_level: str | None = None,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    mode: str | None = None,
    explain: bool = False,
) -> None:
    backend = None
    last_event_t: float | None = None
    first_event_t: float | None = None
    immediate = False
    last_reconcile_t: float | None = None
    apply_retry_at: float | None = None
    apply_retry_delay: float | None = None
    last_stale_check_t = 0.0
    container_refresh_at: float | None = None
    last_conntrack_check_t: float | None = None
    conntrack_check_interval = CONNTRACK_CHECK_INTERVAL_SECONDS
    reload_requested = False
    last_verification_t: float | None = None
    notifications = NotificationReceiver(cfg.RINGBUF_SOCKET_PATH, monotonic=monotonic)
    listener_check = ListenerCheck(lambda **options: listening_sockets(**options), monotonic=monotonic)
    next_listener_check = monotonic() + LISTENER_CHECK_INTERVAL_SECONDS

    def _on_sighup(signum: int, frame: object) -> None:
        nonlocal reload_requested
        reload_requested = True
        notifications.wake()

    previous_sighup = signal.signal(signal.SIGHUP, _on_sighup)

    def _sync(config: cfg.ConfigSnapshot | None = None) -> dict[str, object]:
        nonlocal container_refresh_at
        listener_check.reconcile_started()
        if config is not None:
            report = sync_once(backend, dry_run, mode=mode, explain=explain, config=config)
        elif mode is None and not explain:
            report = sync_once(backend, dry_run)
        else:
            report = sync_once(backend, dry_run, mode=mode, explain=explain)
        if report and not dry_run and getattr(backend, "name", None) == BACKEND_XDP:
            desired = report.get("desired")
            if isinstance(desired, DesiredState):
                listener_check.watch_accept_queues(
                    desired.adaptive_cookie_ports(), set(desired.tcp_accept_pressure_until))
        # A round that reused a container listing may have missed a container
        # that the events behind it announced; no further event will follow.
        stale_for = container_listing_refresh_in()
        container_refresh_at = None if stale_for is None else monotonic() + stale_for
        return report

    def _retry(retried: bool) -> float:
        nonlocal apply_retry_at, apply_retry_delay
        # A new event or reload can resolve the error. Back off only when
        # the previous scheduled retry itself failed.
        if apply_retry_delay is None or not retried:
            apply_retry_delay = min(cfg.DEBOUNCE_SECONDS, APPLY_RETRY_MAX_SECONDS)
        else:
            apply_retry_delay = min(max(apply_retry_delay * 2, APPLY_RETRY_MIN_SECONDS),
                                    APPLY_RETRY_MAX_SECONDS)
        apply_retry_at = monotonic() + apply_retry_delay
        return apply_retry_delay

    def _verify() -> bool:
        """Has a standalone map check found drift or failed to read the maps?"""
        nonlocal last_verification_t
        if backend is None or not hasattr(backend, "verify_kernel_state"):
            return False
        try:
            return bool(backend.verify_kernel_state())
        except (OSError, RuntimeError) as exc:
            log.error("Kernel verification failed, keeping existing policy: %s", exc)
            return True
        finally:
            last_verification_t = monotonic()

    def _apply_module(revision: str, pin_dir: Path) -> str:
        if dry_run or mode not in (None, "enforce") or not isinstance(backend, XdpBackend):
            raise RuntimeError("No active XDP policy controller")

        def retry() -> None:
            nonlocal backend, immediate
            immediate = True
            # A map swap cannot wait for the periodic stale-FD check. Reopen
            # before the next reconciliation writes the last good policy.
            if isinstance(backend, XdpBackend) and backend.is_stale():
                backend.close()
                backend = None

        return _update_syncookie(backend, Path(config_path), revision, pin_dir, _sync, retry)

    resources = ExitStack()
    try:
        run_dir = os.environ.get("RUN_STATE_DIR")
        control = resources.enter_context(module_control.listen(
            Path(run_dir) if run_dir and not dry_run and backend_name != BACKEND_NFTABLES else None))
        if control is not None:
            notifications.arm_control(control.listener)
        notifications.start()
        while True:
            now = monotonic()
            initial = last_reconcile_t is None
            timeout = 1.0
            if last_reconcile_t is not None:
                timeout = min(timeout, max(0.0, FULL_RECONCILE_INTERVAL_SECONDS - (now - last_reconcile_t)))
            if last_event_t is not None and first_event_t is not None:
                timeout = min(timeout, max(0.0, min(
                    cfg.DEBOUNCE_SECONDS - (now - last_event_t),
                    DEBOUNCE_MAX_WAIT_SECONDS - (now - first_event_t),
                )))
            for due_at in (apply_retry_at, container_refresh_at, next_listener_check):
                if due_at is not None:
                    timeout = min(timeout, max(0.0, due_at - now))
            if immediate:
                timeout = 0.0
            notification = None if initial else notifications.wait(timeout)
            if notification is not None:
                first_event_t = (notification.first_seen if first_event_t is None
                                 else min(first_event_t, notification.first_seen))
                last_event_t = notification.last_seen
                immediate = immediate or notification.immediate

            if reload_requested:
                reload_requested = False
                log.warning("SIGHUP received — reloading config from %s", config_path)
                _old_pin_dir = cfg.BPF_PIN_DIR
                _old_nft_family = cfg.NFT_FAMILY
                _old_nft_table = cfg.NFT_TABLE
                _old_preferred = cfg.PREFERRED_BACKEND
                _old_icmp = cfg.ICMP_REPLY_ENABLED
                _old_resources = {name: value for name, value in cfg.snapshot_config().values.items()
                                  if name.startswith(("ABUSEIPDB_", "NFT_"))}
                if not _reload_config(config_path):
                    continue
                if backend is not None and hasattr(backend, "config_reloaded"):
                    backend.config_reloaded()
                if cli_trusted_ips:
                    TRUSTED_SRC_IPS.update(cli_trusted_ips)
                if cli_log_level is None:
                    _lvl = getattr(logging, cfg.LOG_LEVEL.upper(), logging.WARNING)
                    logging.getLogger().setLevel(_lvl)
                    log.setLevel(_lvl)
                _new_resources = cfg.snapshot_config()
                _backend_stale = (
                    cfg.BPF_PIN_DIR != _old_pin_dir
                    # XDP applies ICMP changes during reconciliation. Other
                    # backends must re-check ICMP support via open_backend().
                    or (cfg.ICMP_REPLY_ENABLED != _old_icmp
                        and (backend is None or backend.name != BACKEND_XDP
                             or not hasattr(backend, "is_stale") or backend.is_stale()))
                    or cfg.NFT_FAMILY != _old_nft_family
                    or cfg.NFT_TABLE != _old_nft_table
                    or any(_new_resources.values[name] != value
                           for name, value in _old_resources.items())
                )
                if cfg.PREFERRED_BACKEND != _old_preferred and backend_name == _old_preferred:
                    backend_name = cfg.PREFERRED_BACKEND
                    _backend_stale = True
                if _backend_stale and backend is not None:
                    log.warning(
                        "Backend-critical config changed; closing backend for rebuild."
                    )
                    backend.close()
                    backend = None
                immediate = True

            # Observe/audit can run without root or an installed backend.
            needs_backend = (mode or cfg.POLICY_MODE) not in {"observe", "audit"}
            if not needs_backend and backend is not None:
                backend.close()
                backend = None

            if control is not None and not initial:
                module_control.poll(control, _apply_module)
                notifications.arm_control(control.listener if control.pending is None else None)

            if monotonic() >= next_listener_check:
                next_listener_check = monotonic() + LISTENER_CHECK_INTERVAL_SECONDS
                if listener_check.changed():
                    immediate = True

            now = monotonic()
            if (not dry_run and isinstance(backend, XdpBackend)
                    and backend.poll_tcp_cache(now) is True):
                immediate = True
            event_due = immediate or (
                last_event_t is not None and first_event_t is not None and (
                    now - last_event_t >= cfg.DEBOUNCE_SECONDS
                    or now - first_event_t >= DEBOUNCE_MAX_WAIT_SECONDS
                )
            )
            retry_due = apply_retry_at is not None and now >= apply_retry_at
            refresh_due = container_refresh_at is not None and now >= container_refresh_at
            if (event_due or retry_due or refresh_due or last_reconcile_t is None
                    or now - last_reconcile_t >= FULL_RECONCILE_INTERVAL_SECONDS):
                log.debug("Sync triggered by %s.", "startup" if initial else "event" if event_due else
                          "apply retry" if retry_due else
                          "aged container listing" if refresh_due else "periodic safety check")
                apply_retry_at = container_refresh_at = None
                retried = retry_due and not event_due
                # Consume only this round's hints; the receiver retains new ones during apply.
                last_event_t = first_event_t = None
                immediate = False
                if needs_backend and backend is None:
                    try:
                        backend = open_backend(backend_name)
                        last_verification_t = last_conntrack_check_t = None
                        conntrack_check_interval = CONNTRACK_CHECK_INTERVAL_SECONDS
                        # A dry run writes nothing, the blocklist included.
                        if not dry_run and hasattr(backend, "start_background_refresh"):
                            backend.start_background_refresh()
                        log.info("Backend initialized.")
                    except (OSError, RuntimeError) as exc:
                        log.error("Failed to open backend: %s. Retrying in 5s...", exc)
                        if backend is not None:
                            backend.close()
                            backend = None
                        last_reconcile_t = monotonic()
                        apply_retry_at = last_reconcile_t + 5.0
                        apply_retry_delay = None
                        continue
                try:
                    _sync()
                except DiscoveryError as exc:
                    delay = _retry(retried)
                    log.error("Discovery failed (%s), keeping existing policy and retrying in %.1fs.", exc, delay)
                    continue
                except (OSError, RuntimeError) as exc:
                    if backend is not None:
                        backend.close()
                        backend = None
                    delay = _retry(retried)
                    log.error("Sync error, retrying in %.1fs: %s", delay, exc)
                    continue
                finally:
                    last_reconcile_t = monotonic()

                result = getattr(backend, "last_apply_result", None)
                read_back = False
                if isinstance(result, ApplyResult):
                    apply_failures = len(result.failures) + len(result.unconfirmed)
                    # XDP finishes every real apply with a full map readback,
                    # including on partial failure. Avoid immediately repeating it.
                    if result.applied is not None and all(
                        result.applied.evidence.get(name) in {"confirmed", "unknown"}
                        for name in ("endpoint_map", "tcp_map", "udp_map")
                    ):
                        read_back = True
                        last_verification_t = last_reconcile_t
                    if result.dry_run:
                        apply_failures = 0
                else:
                    apply_failures = getattr(backend, "last_apply_failures", 0)
                if apply_failures and not dry_run:
                    if not read_back:
                        _verify()
                    delay = _retry(retried)
                    log.warning("Reconcile had %d failed or unconfirmed operation(s), retrying in %.1fs.",
                                apply_failures, delay)
                else:
                    apply_retry_delay = None

            if initial:
                continue  # Process notifications received during startup before maintenance.

            if (backend is not None and not dry_run
                    and hasattr(backend, "ensure_conntrack_activation")
                    and (last_conntrack_check_t is None
                         or monotonic() - last_conntrack_check_t >= conntrack_check_interval)):
                last_conntrack_check_t = monotonic()
                if backend.ensure_conntrack_activation() is None:
                    conntrack_check_interval = min(
                        conntrack_check_interval * 2, CONNTRACK_CHECK_MAX_INTERVAL_SECONDS)
                else:
                    conntrack_check_interval = CONNTRACK_CHECK_INTERVAL_SECONDS

            if monotonic() - last_stale_check_t >= 30.0:
                last_stale_check_t = monotonic()
                if backend is not None and hasattr(backend, "is_stale") and backend.is_stale():
                    log.warning(
                        "XDP map FDs are stale (BPF program was reloaded); "
                        "reinitializing backend."
                    )
                    backend.close()
                    backend = None
                    immediate = True
                elif last_verification_t is None or monotonic() - last_verification_t >= 30.0:
                    if _verify() and not dry_run and apply_retry_at is None:
                        _retry(False)

    except KeyboardInterrupt:
        log.info("Shutting down.")
    finally:
        signal.signal(signal.SIGHUP, previous_sighup)
        notifications.close()
        resources.close()
        if backend:
            backend.close()
