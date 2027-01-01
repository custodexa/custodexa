# graphics-clipboard

## Purpose

RDP／VNC 圖形會話的雙向文字剪貼簿：何時把遠端文字自動放進本機、何時保留本機內容並提示、明確貼上與取回的結果告知，以及剪貼簿狀態的保存範圍。內容留存與轉送紀錄見 `clipboard-audit`。

## Requirements

### Requirement: Bidirectional text clipboard sync
RDP and VNC sessions SHALL synchronize plain-text clipboard content in both directions. Remote copy events SHALL be written to the local browser clipboard only when the effective `clipboard_recv_enabled` capability is true, subject to "Remote text is placed locally only while the user is working in that connection". Local clipboard content SHALL be sent to the remote session when the window regains focus only when the effective `clipboard_send_enabled` capability is true.

#### Scenario: Remote copy reaches local clipboard
- **WHEN** the user copies text by working inside the remote desktop session and the effective `clipboard_recv_enabled` capability is true
- **THEN** the same text becomes available in the local browser clipboard (immediately, or upon next window focus if the page was unfocused and the local clipboard has not changed in the meantime)

#### Scenario: Local copy reaches remote session
- **WHEN** the user copies text locally, the effective `clipboard_send_enabled` capability is true, and the user refocuses the session window and pastes inside the remote desktop
- **THEN** the remote paste yields the locally copied text

#### Scenario: Receive disabled blocks remote-to-local
- **WHEN** the effective `clipboard_recv_enabled` capability is false and the user copies text inside the remote desktop
- **THEN** the text does not reach the local clipboard, and the session is otherwise unaffected

#### Scenario: Send disabled blocks local-to-remote
- **WHEN** the effective `clipboard_send_enabled` capability is false and the user attempts to paste into the remote desktop
- **THEN** the content does not reach the remote session, and the paste control is presented as unavailable with a reason

#### Scenario: Policy change requires reconnection
- **WHEN** an administrator disables a clipboard capability while a session is in progress
- **THEN** the in-progress session keeps its original clipboard behaviour and the UI states that reconnection is required

#### Scenario: Permission denied degrades silently
- **WHEN** the browser denies clipboard read permission during automatic synchronization
- **THEN** no permission error is shown, the session continues to work normally, and text the user copies while working in the remote session is still written to the local clipboard where allowed

### Requirement: Clean connection interface
Internal debug information (frontend build version, client state, last message) SHALL NOT be visible in production builds; it MAY be shown in development mode.

#### Scenario: Production build hides debug block
- **WHEN** a user opens an RDP/VNC session in a production build
- **THEN** the toolbar shows only connection controls and status, with no debug information block

### Requirement: Clipboard capabilities are enforced by the graphics gateway
Enforcement SHALL be performed by guacd via the `disable-copy` / `disable-paste` connection parameters, which SHALL be sent explicitly for both RDP and VNC rather than relying on guacd defaults; the browser-side controls SHALL reflect the capability but SHALL NOT be the enforcement point. Because these are connection parameters, a policy change SHALL NOT affect a session already in progress, and the UI SHALL state that reconnection is required.

#### Scenario: Both parameters are always sent
- **WHEN** an RDP or VNC session is established with any combination of the two capabilities
- **THEN** `disable-copy` and `disable-paste` are both sent to guacd with the values for that combination

### Requirement: Clipboard failures do not interrupt the session
Clipboard failures (permission denied, unsupported browser) during automatic synchronization MUST NOT raise an error message and MUST NOT affect the session; failures of an explicit paste SHALL be reported to the user.

#### Scenario: Browser without clipboard access
- **WHEN** the browser provides no clipboard access and the window regains focus
- **THEN** no error message is shown and the session continues to work normally

### Requirement: Remote text is placed locally only while the user is working in that connection
Remote clipboard text SHALL be written to the local clipboard automatically only when the most recent user action was in the connection it came from and the page is focused. In every other case the client SHALL leave the local clipboard unchanged and announce the text. This SHALL apply equally to text that arrives before, during and after a return to the window.

#### Scenario: Copying while working in the remote desktop
- **WHEN** the user copies text in a connection with a copy or cut shortcut, or by clicking there after the first click that returned to the window, and the text arrives while the page is focused
- **THEN** the text is written to the local clipboard without a notice

#### Scenario: Text arrived while away and local is unchanged
- **WHEN** the user worked in a connection, left the window, its text arrived, and the user returns with the local clipboard unchanged
- **THEN** the text is written to the local clipboard without a notice

#### Scenario: Both sides have new text
- **WHEN** remote text arrived while the window was unfocused, the user copied different text locally, and the window regains focus
- **THEN** the local text is kept and sent to the remote sessions that allow it, and the remote text is announced

#### Scenario: Remote text arrives after returning
- **WHEN** the user copied text locally, returned to the window, and older remote text arrives afterwards without any further action in that connection
- **THEN** the local text is kept, a later paste to remote sends the local text, and the remote text is announced

#### Scenario: Text from a connection the user is not using
- **WHEN** text arrives from a connection in a hidden tab, or was copied by someone else on a shared desktop, and the last user action was not in that connection
- **THEN** the local clipboard is unchanged and the text is announced

#### Scenario: Kept local text is not replaced later
- **WHEN** the local text was kept and the window loses and regains focus with no new copy on either side
- **THEN** the local text is still unchanged and no new notice is shown

### Requirement: Only copying and clicking in a connection count as working in it
A copy or cut shortcut (Ctrl or Cmd with C or X, or Ctrl+Insert) or a mouse press in the remote display SHALL set the most recent action to that connection, except the first mouse press after the window regains focus. Other keys in that display, and presses in that connection's toolbar, the tab bar or a notice, SHALL NOT change it.

#### Scenario: Click that only returns to the window
- **WHEN** the user copied text locally and returns by clicking once on the remote display, and older remote text arrives afterwards
- **THEN** the local text is kept and the remote text is announced

#### Scenario: Window switching keys
- **WHEN** the user copied text locally, returns, leaves again with a window switching shortcut such as Alt+Tab, older remote text arrives while away, and the user returns
- **THEN** the local text is kept and the remote text is announced

#### Scenario: Pasting with the keyboard
- **WHEN** the user copied text locally, returns, clicks once in the remote display and presses Ctrl+V, and older remote text arrives afterwards
- **THEN** the local text is kept and the remote text is announced

#### Scenario: Copying by other means
- **WHEN** the most recent action is on the local side and the user copies remote text with a program command that is not a copy or cut shortcut
- **THEN** the local clipboard is unchanged and the remote text is announced

### Requirement: Actions elsewhere in the page count as local
When the most recent action is in a connection, a key or mouse press anywhere in the page other than that connection's display, that connection's toolbar, the tab bar or a notice SHALL set it to the local side, unless "Only copying and clicking in a connection count as working in it" assigns it to another connection. Wheel movement, pointer movement and keystrokes sent by the client itself SHALL NOT count as user actions.

#### Scenario: Copying in a text terminal tab
- **WHEN** the user worked in a graphical connection, switches to a text terminal tab and copies text there, and text from the hidden connection arrives afterwards
- **THEN** the text copied in the terminal is kept and the remote text is announced

#### Scenario: Typing in another connection
- **WHEN** the most recent action was in one connection and the user types ordinary text in the display of another
- **THEN** the most recent action is on the local side

### Requirement: Local clipboard changes are recognized without reading restricted content
On focus, the client SHALL set the most recent action to the local side when the local clipboard differs from the last known content, holds no text, cannot be read, or may not be read because no open connection allows sending. Finding different local text during an explicit paste, or ending that connection, SHALL also set it to the local side.

#### Scenario: Receive-only connection while staying in the window
- **WHEN** the connection allows receiving but not sending, and the user copies text by working in it without leaving the window
- **THEN** the text is written to the local clipboard and the local clipboard is never read

#### Scenario: Receive-only connection after leaving the window
- **WHEN** the connection allows receiving but not sending, and its text arrives while the window is unfocused
- **THEN** on return the local clipboard is neither read nor changed and the text is announced

### Requirement: Clipboard operations run one at a time
Placing remote text, focus synchronization and the results of both clipboard controls SHALL be processed one at a time. A local read during which the window lost focus SHALL be discarded and repeated on the next focus, without a notice. An automatic read that takes longer than one second SHALL be treated as unreadable.

#### Scenario: Remote text arrives during the read
- **WHEN** the window regains focus and newer remote text arrives before the local read completes
- **THEN** the older local text is not sent to that connection

#### Scenario: Leaving again at once
- **WHEN** the window regains focus and loses it again before the local read completes
- **THEN** no notice is shown, and the waiting remote text is handled on the next focus

#### Scenario: Second return during a read
- **WHEN** the user returns, leaves, copies text locally and returns again while the first read is still pending
- **THEN** the newly copied local text is the one that is read and kept

### Requirement: Kept remote text is announced and retrievable
The client SHALL announce kept remote text with one dismissible notice per connection that names the tab as displayed and does not claim that the local side has new text. The notice SHALL stay until the user dismisses it or retrieves the text, newer text from that connection replaces it, or that connection ends. It SHALL be visible in the tab being viewed and SHALL NOT cover the toolbar or the tabs. Tabs with the same name SHALL be told apart.

#### Scenario: Retrieve the kept text
- **WHEN** the notice is shown and the user activates "get remote clipboard" in the named tab
- **THEN** exactly the announced text is written to the local clipboard and the notice closes

#### Scenario: Two connections hold text
- **WHEN** two connections in tabs with the same name both have kept text
- **THEN** two notices are shown and each identifies its own tab

#### Scenario: Viewing a text terminal
- **WHEN** remote text is kept while the tab being viewed is a text terminal
- **THEN** the notice is shown in that tab below the tab bar

#### Scenario: Placing the text fails
- **WHEN** writing to the local clipboard is refused while the page is focused
- **THEN** the text is announced in the same way

### Requirement: Kept text notice works with the keyboard
The notice SHALL be operable with the keyboard, and keys pressed while focus is in it SHALL NOT be sent to the remote session. When a notice that holds focus closes, focus SHALL move to the next notice, or to the remote display or terminal being viewed when none is left; otherwise focus SHALL NOT move.

#### Scenario: Dismissing with the keyboard
- **WHEN** the user moves focus to the close control of the only notice in a graphical tab and presses Enter
- **THEN** the notice closes, no key press or release is sent to the remote session, and focus is on the remote display so that the next key typed reaches the remote session

### Requirement: Returned and empty text is ignored
The last exchange with a connection is the last time the client sent text to it or placed its text on the local clipboard; announcing text is not an exchange. When the last exchange was a send, remote text equal to the sent text, compared with line endings normalized, SHALL NOT change the local clipboard, the retrievable text or the notices. When the last exchange was a placement, equal text SHALL be handled like any other remote text. Empty remote text SHALL be ignored.

#### Scenario: Remote side returns the sent text
- **WHEN** local text was sent to a connection while a notice for that connection is shown, and the connection sends the same text back
- **THEN** the notice stays and retrieving still yields the announced text

#### Scenario: Copying the same remote text again
- **WHEN** text from a receive-only connection was placed locally, the user then copied other text locally, returned, and copied the same remote text again with a copy shortcut
- **THEN** the remote text is written to the local clipboard

#### Scenario: Empty remote clipboard
- **WHEN** a connection sends empty text
- **THEN** the local clipboard is unchanged

### Requirement: Clipboard state is kept per connection in page memory
The last text exchanged, whether it was sent or placed, and the retrievable text SHALL be held for each connection and discarded when it ends or reconnects. The last known local text SHALL be updated only after a successful read or write and discarded when the last graphical connection ends. None of it SHALL be written to browser storage, server storage or logs.

#### Scenario: Every connection receives new local text
- **WHEN** two connections that allow sending are open and the user returns with new local text
- **THEN** both remote sessions receive it

#### Scenario: One of two connections reconnects
- **WHEN** one connection reconnects while another stays open
- **THEN** the reconnected one receives the current local text and has no retrievable text from before, and the other is unaffected

### Requirement: Explicit paste always reports its outcome
Every activation of "paste to remote" SHALL produce a visible message, except that when the connection ends or fails before the paste completes, the connection status SHALL be shown instead. When the local clipboard holds no text, was not readable, or the window was left during the read, the message SHALL state that nothing was sent, and no clipboard content or keystroke SHALL be sent.

#### Scenario: Clipboard holds no text
- **WHEN** the local clipboard is empty or holds only an image or files
- **THEN** a warning says that nothing was sent and only text can be pasted

#### Scenario: Browser does not allow reading
- **WHEN** the browser refuses to read the clipboard
- **THEN** a warning says that nothing was sent and how to allow access

#### Scenario: Leaving before the read completes
- **WHEN** the user activates the control, leaves the window before the read completes, and copies other text
- **THEN** nothing is sent and the warning is shown

#### Scenario: Connection ends before the paste completes
- **WHEN** the connection ends or fails while the local clipboard is being read or the text is being sent
- **THEN** the connection status is shown instead of a paste message

### Requirement: Explicit paste reads the clipboard at the moment of the action
For an explicit paste, the read SHALL start directly from the user action. Text consisting only of whitespace SHALL be treated as text.

#### Scenario: Whitespace is text
- **WHEN** the local clipboard holds only spaces or line breaks
- **THEN** it is sent in the same way as other text

### Requirement: Clipboard controls explain a missing HTTPS address
When the browser provides no clipboard access because the address is not HTTPS, both clipboard controls SHALL state the outcome, the reason, and who can help. The client SHALL NOT announce kept remote text that cannot be retrieved.

#### Scenario: Paste without HTTPS
- **WHEN** the user activates "paste to remote" on an address that is not HTTPS
- **THEN** a warning says that nothing was sent, that the address is not HTTPS, and to use HTTPS or ask an administrator

#### Scenario: Retrieve without HTTPS
- **WHEN** the user activates "get remote clipboard" on such an address after text was copied remotely
- **THEN** a warning says that the text was not placed locally, with the same reason

### Requirement: Sent message does not claim remote receipt
After an explicit paste is sent, the message SHALL state only that the text was sent and SHALL tell the user what to do if it does not appear. It SHALL NOT be styled or worded as confirmation that the remote side received or pasted the text.

#### Scenario: Text is sent
- **WHEN** the user activates the control with text on the local clipboard and sending is allowed
- **THEN** the text and the paste keystroke are sent, and an informational message says it was sent and what to do if it does not appear
