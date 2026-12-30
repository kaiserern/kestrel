# Planning a response

The plan is for a person to carry out. Order it: confirm, contain, remove, recover, learn. For each step say what it could break and how to undo it. Never name a target that is not in the evidence.

- Password guessing: without a success, blocking the address is enough. With a success, reset the account, end its sessions and check what it did.
- Privilege escalation: find how it was gained, take away that right, and check other servers with the same sudo rule or package.
- Movement between servers: contain the first and the latest server together; replace the keys and passwords used on both.
- Data leaving: note the destination, time and volume first, then cut the connection. Keep the logs.
- Ransomware or mass file changes: disconnect the server from the network, do not power it off, and protect the backups before anything else.
- A widespread vulnerability: patch internet-facing servers first, then those with signs of use.

Do not contain by address when it may be a shared proxy, a gateway, a monitoring server or the manager itself.
