# Relay interface and interaction design

## Direction

Relay uses a compact Windows desktop layout inspired by the established Proxifier workflow. Its main window keeps connection monitoring, routing controls, traffic summaries, and activity output close together. Chinese and English labels are selected through the locale setting. Status colors reinforce explicit text labels.

## Main workspace

The main window contains a menu bar, a toolbar, a resizable work area, and a status bar. The toolbar opens the proxy server, rule, name-resolution, and profile views, and provides profile, checker, monitoring, and routing actions.

The work area can show a connection table beside traffic and statistics panels. An activity/output pane can sit below it. The user can toggle these panes and resize the side and lower areas. Layout choices are stored in the Relay profile. The connection filter searches visible rows, and **Routed only** narrows the table to connections with a rule-routing decision.

The connection table presents process, PID, protocol, destination, decision, and state. Selecting a row provides actions to copy its details or create a rule for its process. Monitoring can be paused while the table is reviewed. The status bar shows routing state, DNS mode, throughput, and active connection count.

## Configuration views

- **Proxy Servers** manages endpoint identity, protocol, address, credentials references, enabled state, and health checks.
- **Proxification Rules** edits ordered process, host, and port conditions with direct, block, or proxy actions. The Default rule stays at the end of the list.
- **Proxy Chains** manages ordered upstream members and chain behavior in Relay JSON profiles.
- **Name Resolution** edits local and remote name-resolution preferences.
- **Activity History** filters recorded configuration and health-check activity.
- **Preferences** changes locale, layout, and general behavior.
- **Global Tunnel** exposes the separate full-system tunnel controls and their runtime requirements.

On Windows, the system notification icon restores the main window and shows the active routing state. Its context menu can pause connection-list updates or exit Relay. Preferences independently control minimizing to the tray and hiding the window when the close button is pressed. Closing to the tray is off by default. If the shell rejects the icon, the window remains visible on the taskbar.

New, load, save, and export actions are available from the File menu. Relay JSON stores the complete Relay profile. PPX import and export cover common Proxifier proxies and rule conditions. Passwords are excluded from exported profiles. PPX export reports an error for chains, TLS upstream proxies, and custom UDP settings that fall outside the supported format subset.

## Keyboard interaction

- **Ctrl+N** creates a profile after backing up the current profile.
- **Ctrl+O** loads a profile.
- **Ctrl+S** saves a profile copy.
- **Ctrl+M** opens the profile folder.
- **Ctrl+F** and **F3** open or advance connection search.
- **Space** pauses or resumes monitoring when a text editor is not active.
- **Delete** disconnects the selected routed connection.
- **Ctrl+C** copies the selected connection details.
- **F1** opens help.
- **Escape** closes a menu or editor.

List views also support **Insert** to add, **Enter** to edit, and **Delete** to remove the selected item when no deletion confirmation is pending.

## Runtime boundaries

The UI displays observed Windows connections and the routing decisions Relay has actually recorded. Traffic summaries use the monitor's traffic data. Filtering the table to routed connections does not change those totals. System Proxy, rule routing, and Global Tunnel are separate modes and must follow their own setup guidance. Process and protocol visibility depend on the Windows observation mode and privileges. The off-screen UI test checks layout and editor behavior without starting the service or changing routes.
