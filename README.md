# BitChat Windows

An unofficial Windows desktop client based on the [original BitChat project by Permissionless Tech](https://github.com/permissionlesstech/bitchat). This port uses Bluetooth Low Energy (BLE) for nearby chat and Nostr relays for public geohash channels. It is under development, with partial mobile feature coverage.

## Install

1. Open the [latest GitHub release](https://github.com/personal-coding-lab/bitchat-pc-version/releases/latest) and download the Windows x64 **Setup.exe** from Assets.
2. Run the installer. It installs for the current Windows user and includes the .NET desktop runtime.
3. Open **BitChat Windows** from Start. Enable Bluetooth and open BitChat on a nearby device for mesh chat. Advertising requires an adapter and driver with BLE peripheral support. Nostr channels require internet access.

## Chat

Click the channel name to switch conversations. Type a message and press **Ctrl+Enter** or click the arrow. Your outgoing text appears on the right even when no mesh link is available. Check the chat for send failures.

| Command | Action |
| --- | --- |
| `/id Alice`, `/who` | Change your display name or list verified peers. |
| `/join study`, `/leave` | Switch to a named public mesh room or return to Bluetooth chat. |
| `/msg Bob hello`, `/file Bob C:\Pictures\photo.jpg` | Send a private Noise message or file to a mesh peer. |
| `/group team`, `/ginvite team Bob`, `/gmsg team hello` | Create a private group, invite a peer, or send a group message. |
| `/geo u4pr`, `/geosay hello` | Join a public location channel and publish through a Nostr relay. The geohash is public. |
| `/block Bob`, `/unblock Bob`, `/help` | Manage blocked peers or see available commands. |

Local identity and group keys use Windows DPAPI. Diagnostics are stored in `%LOCALAPPDATA%\BitchatWindows\diagnostics.log`. Received private files are saved in `%USERPROFILE%\Downloads\Bitchat`. Chat history is held in memory.

## Build and package

On Windows with the .NET 11 SDK, run these commands from the repository root. The final command requires Inno Setup 6.

```powershell
dotnet run --project .\src\BitchatWindows\ProtocolSmokeTests -c Release
dotnet publish .\src\BitchatWindows\BitchatWindows.csproj -c Release -r win-x64 --self-contained true -o ..\release-publish
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" .\installer\BitChatWindows.iss
```

The installer is written to `..\release-output`. To uninstall, open **Settings → Apps → Installed apps** and select **BitChat Windows**.
