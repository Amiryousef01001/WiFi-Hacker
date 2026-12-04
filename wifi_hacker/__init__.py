"""WiFi-Hacker — a hands-on Wi-Fi security auditing tool for a university project.

The tool automates the standard WPA2 audit workflow:

    recon -> client discovery -> deauth capture -> handshake -> offline audit -> report

It is built for auditing networks **you own or have explicit written permission
to test**.  It refuses to start without a signed authorization statement.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
