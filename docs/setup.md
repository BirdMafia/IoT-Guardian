# Setting up the hub

The hub is one program. It listens in two places:

| Listener | Address | Who uses it |
| --- | --- | --- |
| Dashboard | `http://127.0.0.1:8765` (this computer only) | You, directly on the hub, or through a local HTTPS proxy such as `tailscale serve` |
| Sensors | `https://<hub-address>:8443` (home network, with `--lan`) | ESP32 sensors, over TLS checked against the hub's own certificate authority |

The dashboard is never exposed to the home network without HTTPS. Data lives in one folder (`--data`): the SQLite database, the hub's keys and its certificates. Back it up and keep it private.

## 1. Install

### Raspberry Pi, Debian or Ubuntu (recommended for always-on)

A Raspberry Pi 4 or 5 or a Pi Zero 2 W is plenty. Raspberry Pi OS Trixie includes Python 3.13. On the older Bookworm release (Python 3.11), install Python 3.12 or newer first, for example with `uv`, or use Docker below.

```bash
git clone https://github.com/BirdMafia/IoT-Guardian.git
cd IoT-Guardian
sudo ./deploy/install-linux.sh
```

This creates a `guardian` system user, installs into `/opt/home-guardian`, keeps data in `/var/lib/home-guardian`, and runs a hardened systemd service that starts on boot.

### Docker (any Linux, including Raspberry Pi)

```bash
docker build -t home-guardian .
docker run -d --name home-guardian --restart unless-stopped --network host \
  -v home-guardian-data:/data home-guardian
```

`--network host` keeps the dashboard port on the host's loopback (for `tailscale serve`) and puts the sensor port on the home network.

### Windows, macOS or Linux desktop

Install Python 3.12 or newer, then:

```bash
pip install git+https://github.com/BirdMafia/IoT-Guardian.git
iot-guardian hub --data ~/home-guardian --lan
```

On Windows use `py -3 -m pip install ...` if `pip` is not on your path, and allow the app through Windows Defender Firewall for **private** networks only when asked. Single-file builds for all three systems are produced by CI on every change (see the `single-file-build` job artifacts).

A desktop works well for trying things out, but sensors can only report while it is awake, so a Pi or another always-on machine is better for real use.

## 2. Create your sign-in

```bash
iot-guardian user YOURNAME --data <data folder>
```

You are asked for a password (10 characters or more). Running the same command again resets the password and signs out all sessions.

## 3. Open the dashboard on your phone

Phones only allow app install and push notifications on HTTPS sites with a trusted certificate. The simplest way to get one, at home and away, without opening any ports on your router, is [Tailscale](https://tailscale.com) (free for personal use):

1. Install Tailscale on the hub and on your phone, and sign in to both with the same account.
2. On the hub run: `sudo tailscale serve --bg 8765`
3. Tailscale prints an address like `https://hub-name.your-tailnet.ts.net`. Open it on your phone and sign in.
4. Install it as an app:
   - **iPhone:** Share, then **Add to Home Screen**. Open it from the Home Screen icon (push needs this on iOS 16.4 or newer).
   - **Android:** Chrome menu, then **Install app**.
5. In **Settings**, tap **Turn on notifications on this device**, then **Send a test notification**.

If you started the hub without the installer, add `--secure-cookies` when it sits behind `tailscale serve` so sign-in cookies are only ever sent over HTTPS.

### No Tailscale? Use ntfy

Install the [ntfy](https://ntfy.sh) app on your phone, subscribe to a long random topic name, and paste the topic URL (for example `https://ntfy.sh/guardian-k3v9x2m7q`) under **Settings → Phone notifications**. Alerts then arrive through ntfy even if you never open the dashboard away from home. Treat the topic name like a password: anyone who knows it can read your alerts.

## 4. Add sensors

1. In the dashboard open **Sensors → Add a sensor**, give it a name, room and type, and tap **Create pairing code**.
2. Enter the code (or scan the QR code) in the sensor's setup page within 10 minutes. The code works once.
3. The sensor appears as **Online** after its first report.

The sensor needs two things from the hub: the pairing code and the hub's CA certificate (`<data folder>/tls/ca.pem`). The hub prints the CA fingerprint at start-up; the firmware setup page shows the same fingerprint so you can confirm you are talking to your own hub.

To move a sensor to new hardware or rotate its key, open it and tap **Re-pair**. To retire it, tap **Remove sensor**; its key stops working at once.

## 5. Tune alerts

Under **Settings → Alert thresholds** you can change the freeze and heat limits, humidity, battery level and how long a door can stay open. **Away mode** on the home screen turns any door opening or motion into an urgent alert.

## Command reference

| Command | What it does |
| --- | --- |
| `iot-guardian try` | Throwaway hub with a simulated house, opens the dashboard |
| `iot-guardian hub-demo` | Automated end-to-end checks with a JSON report |
| `iot-guardian hub --data DIR [--lan] [--port 8765] [--lan-port 8443] [--hostname NAME] [--secure-cookies]` | Run the hub |
| `iot-guardian user NAME --data DIR` | Add a user or reset a password |
| `iot-guardian demo / init / serve / simulate / read` | The original v1 security lab |
