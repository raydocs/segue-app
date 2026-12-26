- macOS and Windows: a kernel the 12 s reconnect watchdog stopped is started
  again after 30, 60, 120 and then every 300 s while protection is on. Before,
  an outage of the node alone left Segue down until a wake, a network change
  or a manual connect. The AI layer stays on the guard throughout, and a
  disconnect cancels the retry.
- macOS and Windows: a kernel that spent its restart budget (`kernel_failed`)
  is started again after the same waits, and at once after a wake or a network
  change. Before, starting or waking the computer before its network was up
  could leave Segue down until a manual connect.
