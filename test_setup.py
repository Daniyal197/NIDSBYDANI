from scapy.all import sniff, conf

print("Available interfaces:")
print(conf.ifaces)

print("\nCapturing 5 packets... browser mein koi website kholo")
packets = sniff(count=5)
for p in packets:
    print(p.summary())