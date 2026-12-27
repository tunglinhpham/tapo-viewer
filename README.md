# Tapo Viewer

A Windows desktop app for watching TP-Link Tapo cameras live over RTSP on your local network.

## 1. Set up the camera (once per camera, in the Tapo phone app)
1. Open the camera → ⚙ **Settings** → **Advanced Settings** → **Camera Account**.
2. Create a username and password. This is separate from your TP-Link ID.
3. Find the camera's IP address under **Settings → Device Info**. Giving it a fixed (DHCP-reserved) IP in your router is a good idea.

## 2. Run
Double-click **Run Tapo Viewer.bat**. The first run installs the dependencies (PyAV, Pillow, sounddevice, winrt) into `.venv`.

Click **＋ Add camera** and enter the name, IP, and camera account details, then click **Test** and **Save**.

## Features
- Multiple cameras in an auto-sized grid
- **Double-click** a camera to enlarge it; **Esc** goes back
- **Right-click** a camera for Snapshot, Record, Sound, Edit, or Remove
- **🔇 Sound** button on each camera plays its microphone through your PC speakers. Only one camera plays at a time.
- **⏺ Record** button on each camera, or **⏺ Record all** in the toolbar, records to MP4 in `Videos\TapoViewer`. Video is saved as-is with no quality loss, and sound is saved as AAC. A red **● REC** timer shows while recording. A recording begins at the camera's next keyframe, usually within 1–2 seconds.
- If the connection drops while recording, the file is closed safely and a new one starts when the camera reconnects
- **🔕 Alerts** button on each camera shows a Windows notification with a picture when the camera detects motion, at most one every 30 seconds per camera. Click the notification to open the app. The choice is remembered.
  - Detection is done by the camera, so turn on **Motion Detection** and set its sensitivity in the Tapo app.
  - The app must be running (minimised is fine). Windows **Do Not Disturb** hides the notifications.
  - The button turns red if the app can't reach the camera's motion detector, and you get a notification after about 45 seconds. It can't tell if Motion Detection or the camera view is switched off in the Tapo app.
  - The last 20 alert pictures are kept in `%APPDATA%\TapoViewer\alerts`.
  - This is a convenience, not a safety device. Don't rely on it as your only baby monitor.
- While any camera is recording or has alerts on, the PC won't go to sleep on its own. The screen can still turn off. Normal sleep settings come back when recording stops and alerts are off, or the app closes. Closing the laptop lid or choosing **Sleep** yourself still puts the PC to sleep.
- **F11** for fullscreen
- Reconnects automatically if a stream drops
- HD (`stream1`) or SD (`stream2`). Use SD for lots of cameras or slow Wi-Fi.
- Custom RTSP URL field, so other RTSP cameras work too
- Snapshots save to `Pictures\TapoViewer`
- Cameras are saved in `%APPDATA%\TapoViewer\cameras.json`. Passwords and custom RTSP URLs are encrypted with Windows DPAPI, so only your Windows account can read them.

## Notes
- Your PC must be on the same network as the camera. Viewing over the internet isn't supported because Tapo's cloud stream isn't public.
- Tapo's local RTSP and ONVIF services run unencrypted over the LAN, so use this app only on a trusted private network.
- Some battery-powered Tapo models (C400/C420/C425, for example) don't support RTSP.
- Sound needs the camera's microphone turned on in the Tapo app. If a camera's stream has no audio, its button shows **No audio**.
- Recordings use fragmented MP4 so footage up to the last keyframe remains playable after an unexpected crash, though closing the app normally (the window's X) is still recommended.
- Problems are logged to `%APPDATA%\TapoViewer\tapo_viewer.log`.
