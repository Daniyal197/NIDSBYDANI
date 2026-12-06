from db.storage import Database


def main() -> None:
    database = Database("data/nids.db")

    print("Last 20 alerts")
    print("-" * 90)
    for a in database.fetch_alerts(limit=20):
        stamp = f"{a.timestamp:.0f}"
        print(f"#{a.id:<4} {a.severity.name:<9} {a.alert_type:<11} {a.src_ip:<16} -> {a.dst_ip:<16} {a.description}")

    print("\nBy type:", database.count_by_type())
    print("By severity:", database.count_by_severity())
    print("Total:", database.total_alerts())

    print("\nSessions")
    for s in database.recent_sessions(5):
        print(s)

    database.close()


if __name__ == "__main__":
    main()