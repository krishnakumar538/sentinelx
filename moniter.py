import psutil
from datetime import datetime

def monitor_network():
    print("=" * 75)
    print("              SENTINELX - NETWORK MONITOR")
    print("=" * 75)

    print("Time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("-" * 75)

    connections = psutil.net_connections(kind="inet")

    print(f"{'Protocol':<10} {'Local Address':<25} "
          f"{'Remote Address':<25} {'Status':<15}")
    print("-" * 75)

    for conn in connections:
        if conn.laddr:
            local_ip = conn.laddr.ip
            local_port = conn.laddr.port
        else:
            local_ip = "-"
            local_port = "-"

        if conn.raddr:
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
        else:
            remote_ip = "-"
            remote_port = "-"

        protocol = "TCP" if conn.type == 1 else "UDP"

        local_address = f"{local_ip}:{local_port}"
        remote_address = f"{remote_ip}:{remote_port}"

        status = conn.status if conn.status else "NONE"

        print(f"{protocol:<10} {local_address:<25} "
              f"{remote_address:<25} {status:<15}")

    print("-" * 75)
    print("Monitoring completed.")

if __name__ == "__main__":
    monitor_network()
