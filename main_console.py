import logging
import time

from core.engine import DetectionEngine
from core.sniffer import PacketSniffer
from db.storage import Database

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def format_alert(alert) -> str:
    return (
        f"[{alert.time_str}] [{alert.severity.name:<8}] {alert.alert_type:<11} "
        f"{alert.src_ip} -> {alert.dst_ip} | {alert.description}"
    )


def main() -> None:
    database = Database("data/nids.db")
    database.start_session()

    def handle_alert(alert) -> None:
        database.insert_alert(alert)
        print(format_alert(alert))

    engine = DetectionEngine("config/rules.yaml", on_alert=handle_alert)
    sniffer = PacketSniffer(on_packet=engine.process)
    sniffer.start()
    print("NIDS running. Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        database.end_session(engine.packet_count, engine.alert_count)
        database.close()
        print(f"\nPackets analysed: {engine.packet_count} | Alerts: {engine.alert_count}")


if __name__ == "__main__":
    main()