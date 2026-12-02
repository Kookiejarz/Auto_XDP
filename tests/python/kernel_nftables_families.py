"""The nftables backend in single-family tables (`family = "ip"` or `"ip6"`).

nft validates a rule against its table's family, so a ruleset that loads in an
inet table can be refused here. Each family's table is loaded for real and its
endpoint admission is checked with connections from the namespace.

Run only through tests/bash/test_integration.sh inside its private fixture.
"""
from __future__ import annotations

import subprocess
import sys

from kernel_bogon_replies import probe

TABLE = "axdp_integ"


def check(ns: str, family: str, host: str, trusted: set[str]) -> None:
    from auto_xdp import config as cfg
    from auto_xdp.backends.nftables import NftablesBackend
    from auto_xdp.state import DesiredState, EndpointPolicy

    cfg.NFT_FAMILY, cfg.NFT_TABLE = family, TABLE
    cfg.BOGON_FILTER_ENABLED = True
    cfg.SLOT_DEFAULT_ACTION = "drop"
    endpoint = ("tcp", host, 7707, "public")
    backend = NftablesBackend()
    try:
        # Every optional rule group is on, so the whole ruleset is validated.
        result = backend.reconcile(DesiredState(
            endpoint_policies={endpoint: EndpointPolicy(allow=True, reason="test grant")},
            bogon_filter_enabled=True, trusted_cidrs=trusted), dry_run=False)
        assert result.successful, result
        assert result.applied.endpoint_admission[endpoint] == "admitted", result
        listing = subprocess.run(["nft", "list", "table", family, TABLE], capture_output=True, text=True, check=True)
        assert "dport 7707" in listing.stdout and "nfproto" not in listing.stdout
        assert probe(ns, host, 7707), f"{family}: authorized port was not reachable"
        assert not probe(ns, host, 7708), f"{family}: closed port was reachable"
    finally:
        backend.close()
        subprocess.run(["nft", "delete", "table", family, TABLE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"nftables {family}: ruleset loaded, authorized port admitted, closed port dropped")


if __name__ == "__main__":
    namespace, host4, host6 = sys.argv[1:4]
    # The fixture's IPv4 peer is RFC1918, a bogon unless trusted.
    check(namespace, "ip", host4, {"10.99.0.0/24"})
    check(namespace, "ip6", host6, set())
