"""AbuseIPDB threat-intel integration.

Fetches borestad/blocklist-abuseipdb IPv4 blocklists and syncs them to the
abuseipdb_v4 BPF LPM trie. Upstream does not publish IPv6 lists (SLAAC
privacy churn makes long-window v6 blocklists nearly useless), so this
integration is IPv4-only.

Usage: XdpBackend.start_background_refresh() constructs and starts the syncer
when [abuseipdb] enabled = true; only the daemon calls it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
import http.client
import ipaddress
import logging
import socket
import threading
import urllib.error
import urllib.request

from auto_xdp.bpf.maps import BpfBaseMap, BpfLpmMap
from auto_xdp.bpf.syscall import map_max_entries
from auto_xdp.config import ABUSEIPDB_SOURCE_FILES

log = logging.getLogger(__name__)

# The configuration accepts exactly these keys, so a source reaches this
# module only if it names a list.
_SOURCES_V4: dict[str, str] = dict(ABUSEIPDB_SOURCE_FILES)

DEFAULT_BASE_URL = "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/refs/heads/main"
DEFAULT_SOURCES = ["s1003d"]
DEFAULT_REFRESH_SECONDS = 3600.0
# The shortest refresh interval, and the first wait after a failed refresh.
MIN_REFRESH_SECONDS = 60.0
# How long stop() waits for a thread that is still downloading.
STOP_JOIN_SECONDS = 5.0


class FetchFailed(Exception):
    """One blocklist file could not be downloaded; str() says which and why."""


class RefreshIncomplete(Exception):
    """A refresh left the map short of what the sources list; str() says why."""


class MapUpdateFailed(RefreshIncomplete):
    """The lists were downloaded, but the map could not take them."""


def fetch_blocklist(source_key: str, base_url: str) -> list[str]:
    """Fetch one IPv4 blocklist file from borestad/blocklist-abuseipdb.

    Returns IP strings; comments and blank lines are stripped. Raises
    FetchFailed on any network error.
    """
    url = f"{base_url.rstrip('/')}/{_SOURCES_V4[source_key]}"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    # Not every failed download is an OSError: a response that ends before
    # its announced length is an HTTPException, a URL without a scheme a
    # ValueError.
    except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
        raise FetchFailed(f"{url}: {exc}") from exc
    result = []
    for line in body.splitlines():
        # borestad annotates each IP with " # CC ASN org" metadata; strip
        # any inline comment so the bare address survives.
        comment_at = line.find("#")
        if comment_at != -1:
            line = line[:comment_at]
        stripped = line.strip()
        if stripped:
            result.append(stripped)
    return result


class BpfRiskMaps(BpfBaseMap):
    """Wraps the abuseipdb_v4 LPM trie.

    Whether the data path consults the trie is a flag in xdp_runtime_cfg. The
    backend's reconcile writes that struct, timing and flags together, from
    the configuration. Nothing here touches it: a second writer on another
    thread could only republish what it had read a moment earlier.
    """

    def __init__(self, path4: str) -> None:
        self._map4 = BpfLpmMap(path4, socket.AF_INET)
        # Asked of the map itself: a generation that was loaded before an
        # upgrade keeps the size it was created with until the next reload.
        self._max_entries = map_max_entries(self._map4.fd)

    def close(self) -> None:
        m = getattr(self, "_map4", None)
        if m is not None:
            m.close()

    def carry_over(self, source_path4: str) -> int:
        """Copy the blocklist pinned at *source_path4* into this map.

        Returns the number of entries the source holds. Raises OSError when
        the source cannot be read or an entry cannot be written.
        """
        source = BpfLpmMap(source_path4, socket.AF_INET)
        try:
            entries = source.active_keys()
        finally:
            source.close()
        for cidr in sorted(entries - self._map4.active_keys()):
            if not self._map4.set(cidr, 1):
                raise OSError(f"failed to copy AbuseIPDB entry {cidr}")
        return len(entries)

    @staticmethod
    def _normalize_v4(ips: list[str]) -> Iterator[str]:
        seen: set[str] = set()
        for raw_ip in ips:
            value = raw_ip.strip()
            if not value or value.startswith("#"):
                continue
            if ":" in value:
                try:
                    ipaddress.IPv6Network(value, strict=False)
                except ValueError as exc:
                    raise ValueError(f"invalid IPv6 blocklist entry: {value!r}") from exc
                continue
            try:
                cidr = str(ipaddress.IPv4Network(
                    value if "/" in value else f"{value}/32",
                    strict=False,
                ))
            except ValueError as exc:
                raise ValueError(f"invalid IPv4 blocklist entry: {value!r}") from exc
            if cidr not in seen:
                seen.add(cidr)
                yield cidr

    def replace_all(self, ips: list[str], cancelled: Callable[[], bool] = lambda: False) -> int | None:
        """Replace all map entries with *ips* without an empty-map window.

        Input is fully validated before touching the BPF map. New entries are
        written before stale entries are removed, so readers see either the old
        blocklist or a fail-closed union of old and new entries. Any update
        failure rolls back the changes. IPv6 entries in *ips* are validated
        and ignored.

        *cancelled* is asked for every entry and before every map operation.
        Once it says yes the update makes no further operation and returns
        None, leaving such a union: an owner that is shutting down gets its
        map back at once, where undoing a large list would hold it for as
        long as staging did.

        Returns the count of v4 entries successfully written.
        """
        return self._update(ips, cancelled, remove_stale=True)

    def add_all(self, ips: list[str], cancelled: Callable[[], bool] = lambda: False) -> int | None:
        """Add *ips* to the map and remove nothing.

        For a refresh that could not download every source: what the missing
        sources listed last time stays blocked. Validated, cancelled, rolled
        back and counted like replace_all.
        """
        return self._update(ips, cancelled, remove_stale=False)

    def _update(self, ips: list[str], cancelled: Callable[[], bool], *, remove_stale: bool) -> int | None:
        target: set[str] = set()
        for cidr in self._normalize_v4(ips):
            if cancelled():
                return None
            target.add(cidr)
        previous = set(self._map4.active_keys())
        # New entries are written before stale ones are removed, so for a
        # moment the map holds both. Refused here, an update that cannot fit
        # costs no map operation; the kernel would refuse it only after
        # everything that does fit had been staged and had to be undone.
        if len(target) > self._max_entries:
            raise RuntimeError(
                f"the sources list {len(target)} addresses and the map holds {self._max_entries}")
        needed = len(previous) + len(target - previous)
        if needed > self._max_entries:
            raise RuntimeError(
                f"old and new entries together need room for {needed} addresses "
                f"and the map holds {self._max_entries}")
        added: list[str] = []
        removed: list[str] = []

        try:
            for cidr in sorted(target - previous):
                if cancelled():
                    return None
                if not self._map4.set(cidr, 1):
                    raise RuntimeError(f"failed to stage AbuseIPDB entry {cidr}")
                added.append(cidr)

            for cidr in sorted(previous - target if remove_stale else ()):
                if cancelled():
                    return None
                if not self._map4.delete(cidr):
                    raise RuntimeError(f"failed to remove stale AbuseIPDB entry {cidr}")
                removed.append(cidr)
        except Exception:
            # Remove staged entries first, then restore stale entries. This
            # ordering also works when the map was full before the update.
            for cidr in reversed(added):
                if cancelled():
                    break
                if not self._map4.delete(cidr):
                    log.error("Failed to roll back staged AbuseIPDB entry %s", cidr)
            for cidr in removed:
                if cancelled():
                    break
                if not self._map4.set(cidr, 1):
                    log.error("Failed to restore AbuseIPDB entry %s", cidr)
            raise

        return len(target)


class AbuseIPDBSyncer:
    """Background thread: periodically fetches blocklists and updates BPF maps."""

    def __init__(
        self,
        risk_maps: BpfRiskMaps,
        *,
        base_url: str = DEFAULT_BASE_URL,
        sources: list[str] | None = None,
        refresh_seconds: float = DEFAULT_REFRESH_SECONDS,
    ) -> None:
        self._maps = risk_maps
        self._base_url = base_url
        self._sources = list(sources) if sources is not None else list(DEFAULT_SOURCES)
        self._refresh_seconds = max(float(refresh_seconds), MIN_REFRESH_SECONDS)
        self._stop = threading.Event()
        # Held for the length of a map update, so that stop() can tell when
        # the thread is out of the map.
        self._update_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        # A stopped syncer stays stopped: its thread may still be finishing a
        # download, and clearing the flag would let it write after all.
        if self._thread is not None or self._stop.is_set():
            return
        self._thread = threading.Thread(
            target=self._run,
            name="abuseipdb-syncer",
            daemon=True,
        )
        self._thread.start()
        log.info(
            "AbuseIPDB syncer started (sources=%s refresh=%ds)",
            self._sources,
            int(self._refresh_seconds),
        )

    def stop(self) -> None:
        """Return once the thread can make no further map operation.

        The caller closes the map next, and the descriptor number it frees
        may name another map a moment later. A download cannot be interrupted
        and may outlast the wait below; the thread then finds the flag set
        when the download returns and ends without touching the map.
        """
        self._stop.set()
        # An update in progress sees the flag before its next entry and lets
        # go of the lock; one that has not begun finds the flag once it has
        # the lock. Getting the lock here therefore means no operation is in
        # flight and none will follow.
        with self._update_lock:
            pass
        if self._thread is not None:
            self._thread.join(timeout=STOP_JOIN_SECONDS)
            self._thread = None

    def _run(self) -> None:
        # A refresh that failed is tried again well before the next regular
        # one: after a failed first download the blocklist is empty, and an
        # hour is a long time to stay unprotected over a DNS hiccup at boot.
        # The wait doubles so that a long outage is not hammered.
        retry_seconds = MIN_REFRESH_SECONDS
        while not self._stop.is_set():
            wait = min(retry_seconds, self._refresh_seconds)
            try:
                self._refresh()
            except Exception as exc:
                if self._stop.is_set():
                    return
                retry_seconds = wait * 2
                if isinstance(exc, RefreshIncomplete):
                    level = logging.ERROR if isinstance(exc, MapUpdateFailed) else logging.WARNING
                    log.log(level, "AbuseIPDB: %s; next attempt in %ds", exc, int(wait))
                else:
                    # Nothing else loads or renews the blocklist: a refresh that
                    # fails in a way nobody foresaw must not be the last one.
                    log.exception("AbuseIPDB refresh failed; next attempt in %ds", int(wait))
            else:
                wait, retry_seconds = self._refresh_seconds, MIN_REFRESH_SECONDS
            self._stop.wait(wait)

    def _refresh(self) -> None:
        """Bring the map up to date with the sources.

        Raises RefreshIncomplete when it could not, having left in the map
        everything that was there before.
        """
        ips: list[str] = []
        seen: set[str] = set()
        failed: list[str] = []
        for src in self._sources:
            if self._stop.is_set():
                return
            try:
                fetched = fetch_blocklist(src, self._base_url)
            except FetchFailed as exc:
                failed.append(str(exc))
                continue
            for ip in fetched:
                if ip not in seen:
                    seen.add(ip)
                    ips.append(ip)
        if self._stop.is_set():
            return
        downloads = f"download failed ({', '.join(failed)})" if failed else None
        if not ips:
            raise RefreshIncomplete(f"{downloads or 'the sources list no addresses'}; blocklist left as it was")
        try:
            with self._update_lock:
                # Without every source there is no telling which entries are
                # stale: the ones missing from this round may only be listed
                # by the source that failed.
                update = self._maps.add_all if failed else self._maps.replace_all
                v4 = update(ips, self._stop.is_set)
        except (OSError, ValueError, RuntimeError) as exc:
            detail = f"map update failed ({exc}); blocklist left as it was"
            raise MapUpdateFailed(f"{downloads}; {detail}" if downloads else detail) from exc
        if v4 is None:
            log.info("AbuseIPDB: update interrupted by shutdown; the next refresh completes it")
        elif downloads:
            raise RefreshIncomplete(
                f"{downloads}; nothing removed, the {v4} addresses of the other sources are loaded")
        else:
            log.info("AbuseIPDB: loaded %d IPv4 risk IPs", v4)
