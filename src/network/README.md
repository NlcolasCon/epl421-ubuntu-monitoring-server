# EPL421 network experiments

## Prerequisites
- Ubuntu VM: `iperf3` (installed by `setup.sh`).
- VirtualBox NAT forwarding: host IP `127.0.0.1`, TCP host port `9003`, guest port `5201`.
- Windows host: an `iperf3.exe` client on `PATH` (or pass `-Iperf 'C:\path\to\iperf3.exe'`).
- The monitoring stack is installed and running (`setup.sh`).

## Run

On Ubuntu (keep the terminal open):

```bash
bash /opt/epl421-alerts/network/start-server.sh
```

On Windows PowerShell, from this `src/network` folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\network-receive.ps1     # Windows -> VM
powershell -ExecutionPolicy Bypass -File .\network-transmit.ps1    # VM -> Windows (iperf3 -R)
powershell -ExecutionPolicy Bypass -File .\network-receive.ps1 -Duration 240 -Streams 4
```

`-ExecutionPolicy Bypass` applies to that one command only. Windows blocks `.ps1` files by default, and also blocks files extracted from a downloaded zip.

Both tests default to 180 seconds and 4 parallel streams (`-Duration 15..600`, `-Streams 1..8`).

Results are saved as JSON in `results\` next to the scripts. In Grafana or Prometheus, watch `host:network_receive:bytes_per_second` or `host:network_transmit:bytes_per_second`.

These are controlled TCP load tests, not DoS simulations. Over the NAT the throughput may differ from our runs (receive 173 Mbit/s, transmit 156 Mbit/s). Press Ctrl+C to abort; stopping `start-server.sh` closes the server.
