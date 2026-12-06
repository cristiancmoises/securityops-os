# Install Security Ops OS from a Windows PC

> **Experimental v1.14.1 r14 preview:** do not follow this procedure with
> the current image. Only QEMU live mode was tested. Complete installation,
> Windows dual boot and physical hardware are not validated. Do not resize
> partitions or write to existing disks. See the [live preview](../GET_THE_ISO.md).

## Reference for a validated release


*Português: [INSTALL-FROM-WINDOWS.pt-BR.md](INSTALL-FROM-WINDOWS.pt-BR.md)*

This guide is for people who use Windows today. You can **keep Windows** and
choose between Windows and Security Ops OS at every start, or give a whole disk
to Security Ops OS.

You need:

- A 64-bit PC that runs Windows 10 or 11 in **UEFI** mode on a **GPT** disk
  (almost every PC sold since 2013).
- A USB stick of **16 GB or more**. Everything on it will be erased.
- **64 GB or more** of unallocated disk space to install next to Windows.
- A network connection while installing (the installer downloads packages).
- About an hour, with the charger plugged in on a laptop.

> **Back up your files first.** The installer never resizes, moves or formats
> Windows partitions, but any change to a disk carries risk.

---

## Step 1 — Download and check the ISO

1. Download the ISO and its SHA-256 value from [GET_THE_ISO.md](../GET_THE_ISO.md).
2. Run the read-only readiness check. Open **PowerShell as administrator**
   (Win+X → *Terminal (Admin)*), go to the download folder and run:

   ```powershell
   cd $HOME\Downloads
   powershell -ExecutionPolicy Bypass -File .\SecurityOps-Check.ps1 `
     -Iso .\securityops-live.iso -Sha256 <published-sha256>
   ```

   `SecurityOps-Check.ps1` is in the source tree under `tools/windows/`. It
   only reads: it reports the checksum, UEFI mode, Secure Boot, BitLocker, Fast
   Startup, disk type and unallocated space, each with the fix to apply.

Do not continue if the checksum does not match.

## Step 2 — Make room (to keep Windows)

Skip this step if you will erase a whole disk.

1. Press **Win+X → Disk Management**.
2. Right-click **C:** → **Shrink Volume…**
3. Enter **71680** (MB, about 70 GB) or more and click **Shrink**.
4. Leave the new space **Unallocated**. Do not create or format a partition
   there; the installer uses it by itself.

If Windows allows only a small shrink, run *Disk Cleanup*, disable hibernation
(`powercfg /h off` in an admin terminal) and try again.

## Step 3 — Prepare Windows

- **BitLocker / Device encryption** (common on Windows 11): save your recovery
  key from <https://aka.ms/myrecoverykey> or print it. Windows can ask for it
  once after the boot entries change. Optionally suspend protection first:
  `manage-bde -protectors -disable C: -RebootCount 2` in an admin terminal.
- **Fast Startup**: Control Panel → Power Options → *Choose what the power
  buttons do* → *Change settings that are currently unavailable* → untick
  *Turn on fast startup*.

## Step 4 — Write the ISO to the USB stick

Use one of these free tools. Each erases the USB stick.

- **balenaEtcher** (simplest): *Flash from file* → the ISO → *Select target* →
  your USB stick → *Flash!*
- **Rufus**: select the USB stick and the ISO, press *START*; when asked, choose
  **Write in DD Image mode**.
- **Ventoy**: copy the ISO onto an existing Ventoy stick.

## Step 5 — Boot from the USB stick

1. **Turn Secure Boot off.** This release installs an unsigned boot chain, so
   the installer refuses to start while Secure Boot is on. Open the firmware
   setup (usually **F2**, **Del**, **F10** or **Esc** at power-on, or from
   Windows: *Settings → System → Recovery → Advanced startup → Restart now →
   Troubleshoot → UEFI Firmware Settings*), set *Secure Boot* to **Disabled**
   (often on the *Security* or *Boot* tab), save and exit.
2. With the USB stick plugged in, open the **boot menu** (often **F12**, **F11**,
   **F9** or **Esc**) and choose the entry that begins with **UEFI:** and names
   your USB stick.
3. The live user is `securityops`. Its password is generated at every boot and
   shown only on the first text console: press **Ctrl+Alt+F1** to read it and
   **Ctrl+Alt+F7** to return to the login screen.

## Step 6 — Run the installer

Press **Super+Shift+I** (Super is the Windows key), or open a terminal
(Super+Enter) and type `security-ops-install`. Use the **arrow keys** to move,
**Space** to select, **Enter** to confirm and **Tab** to reach the buttons.

1. **Before you start** — a checklist warns about battery and network when
   needed. For Wi-Fi, run `nmtui` in a terminal first.
2. **Keyboard** — pick your layout, then type the short check text exactly as
   shown, so passwords are entered with the right keys.
3. **Language, time zone, computer name and your account.** Your password must
   be 12–128 characters. Root stays locked; your account administers the system
   with `sudo`.
4. **Desktop** — Sway is the default.
5. **How to install**
   - *Install alongside Windows* lists only GPT disks that have an EFI system
     partition and at least 64 GB unallocated. Windows partitions are never
     resized, moved, retyped or formatted: the installer re-reads the partition
     table after you review it and refuses if anything changed, then creates
     one partition in the free space and checks the start, size, type and GPT
     identifier of every existing partition against the original layout. The boot loader is added next to
     Windows Boot Manager in the existing EFI partition, under `EFI/SecurityOps`.
   - *Erase a whole disk* deletes everything on the chosen disk. If Windows is
     found there, you get an extra warning.

   The USB stick you booted from is never offered.
6. **Encryption** — recommended. The passphrase must be 20–254 characters. The
   first unlock prompt appears before your keyboard layout loads, so the
   installer switches to the US layout while you type it.
7. **File system** — keep **ext4** unless you need Btrfs or XFS.
8. **Review**, then type **INSTALL** (alongside) or **ERASE** (whole disk) in
   capitals. Nothing is written before this.

Installation downloads and configures the system; it can take from 20 minutes
to over an hour depending on the connection.

## Step 7 — First start

Remove the USB stick and restart. A menu offers **Security Ops OS** and
**Windows**.

- **Encrypted install:** GRUB asks for the LUKS passphrase (US layout) *before*
  showing that menu. To start Windows without typing it, use the firmware boot
  menu (F12/F11/F9/Esc) and pick *Windows Boot Manager*.
- **PC goes straight into Windows?** Open the firmware boot menu and pick
  **SecurityOps**, or move it to the top of the boot order in the firmware setup.
- **Windows asks for a BitLocker recovery key?** Enter the key saved in Step 3.
  Once Windows starts normally, re-enable protection if you suspended it:
  `manage-bde -protectors -enable C:`.

### Clock

Windows keeps local time in the hardware clock; Security Ops OS keeps UTC.
After switching systems the clock can look shifted until it syncs over the
network. To make Windows use UTC as well, run in an admin terminal and restart:

```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" /v RealTimeIsUniversal /t REG_DWORD /d 1 /f
```

## Removing Security Ops OS later

These steps apply to an installation alongside Windows. Back up the files you
want to keep and have your BitLocker recovery key available.

1. In the installed Security Ops OS, run
   `lsblk -o NAME,TYPE,SIZE,PARTLABEL,PARTUUID,MOUNTPOINTS`. Find the device
   mounted at `/` in the tree. Record the size and **PARTUUID** of its
   `securityops-root` partition. With encryption, the device mounted at `/`
   appears below that partition.
2. Select **Windows Boot Manager** in the firmware menu and confirm Windows
   starts. Open PowerShell as administrator and run the read-only command below.
   Match the recorded PARTUUID to **Guid** and check the size. Use **DiskNumber**
   and **PartitionNumber** from this session to locate that exact partition.
   Stop if you cannot identify a single match. [Windows partition identifiers](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/msft-partition)

   ```powershell
   Get-Partition | Sort-Object DiskNumber, Offset |
     Format-List DiskNumber, PartitionNumber, Guid, Size, Offset
   ```

3. In **Disk Management**, delete only the verified Security Ops partition.
   Preserve the EFI, Microsoft Reserved and Windows Recovery partitions.
   Extend C: only if the freed space immediately follows C: on the same disk.
   [Microsoft's guide to extending a volume](https://learn.microsoft.com/en-us/windows-server/storage/disk-management/extend-a-basic-volume)
4. Set **Windows Boot Manager** first in the firmware boot order. The old
   SecurityOps entry and EFI files can stay in place.

## Known limits

- UEFI and GPT only; a legacy-BIOS (CSM) or MBR Windows install cannot be
  dual-booted.
- Secure Boot must stay off: the boot chain is not Microsoft-signed.
- The installer does not shrink Windows; Windows' Disk Management does that
  (Step 2).
