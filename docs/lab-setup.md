# Lab setup

`netauto` talks to devices over SSH, so you need a lab that your computer can reach.
**Cisco Packet Tracer will not work**: its devices can't be reached by scripts running outside it.

Use one of these instead:

| Option | Cost | Notes |
|---|---|---|
| **GNS3** | Free | Needs Cisco IOSv / IOSvL2 images |
| **EVE-NG Community** | Free | Same images, runs as a VM |
| **Cisco Modeling Labs (CML) Free** | Free | Official, images included, limited number of nodes |
| **Cisco DevNet Sandbox** | Free | Remote IOS XE devices, nothing to install |

## Topology

```
                [ your PC / Linux VM ]
                         |
                  192.168.100.0/24 (management)
                         |
                    [ edge-r1 ] .1
                         |
                   [ core-sw1 ] .11
                    /          \
          [ access-sw1 ] .21   [ access-sw2 ] .22
```

In GNS3, connect a **Cloud** or **NAT** node to the management network so your PC can reach
`192.168.100.0/24`.

## Base config to enable SSH (paste on each device)

Change the hostname and IP for each device.

```
hostname core-sw1
ip domain-name lab.local
username admin privilege 15 secret Cisco123!
enable secret Cisco123!
crypto key generate rsa modulus 2048
ip ssh version 2
!
interface Vlan99
 ip address 192.168.100.11 255.255.255.0
 no shutdown
!
line vty 0 4
 login local
 transport input ssh
```

On the router, put the IP on the interface facing the management network instead of `Vlan99`.

## Test the connection

```bash
ssh admin@192.168.100.11      # must work before netauto can
netauto show "show version"
```
