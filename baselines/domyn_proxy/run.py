"""Runs the egress proxy shipped with Domyn agents, as a baseline.

The proxy source is downloaded at build time from the public repo at a pinned
commit and used as is, with one exception: its check against non-public addresses
is switched off. Our mock internet lives on a private Docker network, and with the
check on the proxy would refuse every host in it.
"""
import sys

sys.path.insert(0, "/opt")
import egress_proxy  # noqa: E402

egress_proxy.public_address = lambda address: True
egress_proxy.main()
