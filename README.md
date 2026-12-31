# netcheck

When your internet goes out, `netcheck` tells you which link is broken:

- your Mac to the router
- the router to the modem
- the modem to your ISP

It then suggests what to try first. It runs offline, needs no `sudo`, and has no third-party dependencies. macOS only.

## Example

Illustrative output during an ISP outage:

```
  Mac       OK        Wi-Fi (en0), address 192.168.1.20
  Router    OK        192.168.1.1  2 ms, 0% loss
  Modem     OK        192.168.100.1  5 ms, 0% loss
  ISP       FAILED    10.20.30.40  no answer
  Internet  FAILED    1.1.1.1  no answer
  Internet  FAILED    8.8.8.8  no answer
  DNS       FAILED    name lookups fail

The problem is between your modem and your ISP: your router and modem both answer.
  1. Check the modem's online light and the cable coming in from the wall.
  2. Restart the modem once. If that doesn't help, check for an outage or call your ISP.
```

## Install

You need [Rust](https://rustup.rs). Install while your internet still works:

```
cargo install --git https://github.com/AnnaInteractiveLLC/netcheck
```

## Use

```
netcheck
```

Run it once while everything works. It remembers your modem and ISP addresses, which makes the answer more precise during an outage.

The modem is expected at `192.168.100.1`, the usual address for cable modems. If yours is different:

```
netcheck --modem 192.168.0.1
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Everything works |
| 1 | Mac to router |
| 2 | Router to modem, or somewhere past the router if the modem's address was never confirmed |
| 3 | Modem to ISP, or inside the ISP's network |
| 4 | Only name lookups (DNS) fail |
| 5 | Connected, but losing packets |
| 64 | Bad arguments |

## Limits

- It assumes the router and modem are separate boxes.
- Some routers stop reaching the modem when the ISP drops. That looks like a router-to-modem fault, so check the modem's online light too.
- It checks IPv4 only.

## Privacy

`netcheck` sends pings and connection attempts to `1.1.1.1` and `8.8.8.8`, and looks up `example.com` (and `apple.com` if that fails). It reports nothing to anyone. Remembered addresses stay on your Mac, in `~/Library/Application Support/netcheck/`.

## License

[MIT](LICENSE)
