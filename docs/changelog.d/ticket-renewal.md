- **Segue no longer cuts connections when its device ticket runs out.** The
  ticket lasts 12 hours by default. After that the relay refused every new
  connection, automatic retries reused the old ticket, and only a manual
  connect or opening the menu renewed it. The Windows and Mac apps now renew
  it in its last hour while protection is on, and the helpers put it into the
  running kernel instead of restarting it. A changed node list, policy or AI
  list still restarts the kernel. Needs a kernel with `POST /v1/ticket`
  (segue-core #127); with an older one the helper restarts it as before.
- **Mac: the helper asks a reconnecting kernel to connect every second**, as
  Windows does, so a short outage without new traffic no longer ends in the
  12 s stop and the 30 s wait.
