HyroGramm 13.5 - Remote client

1. Install and connect Tailscale on this computer.
2. Connect the computer to the same tailnet as HONOR.
3. On HONOR, start HyroGrammServer with HYRO_API_BIND_IP set to HONOR's Tailscale IPv4.
4. Double-click Start-HyroGrammClient.cmd, enter HONOR's Tailscale IPv4 only (no port).
5. Use a DIFFERENT HyroGramm account from the account used on HONOR.

This client contains no PostgreSQL or RabbitMQ server; it talks to the REST API
on HONOR through the Tailscale VPN. No port forwarding is required.
IMPORTANT: The current automatic DH exchange does not authenticate peers.
Check the DH fingerprint outside HyroGramm for MITM protection.
