#!/usr/bin/env python3
"""
Бот для парсинга сетевого трафика.
Захватывает и анализирует сетевые пакеты (IP, TCP, UDP, HTTP).
"""

import argparse
import signal
import sys
from collections import defaultdict
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP, Raw
except ImportError:
    print("Установите scapy: pip install scapy")
    sys.exit(1)


class TrafficParser:
    """Парсер сетевого трафика."""

    def __init__(self, interface=None, verbose=True):
        self.interface = interface
        self.verbose = verbose
        self.stats = defaultdict(int)
        self.running = True

    def _parse_packet(self, packet):
        """Парсинг одного пакета."""
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            protocol = packet[IP].proto

            self.stats["total"] += 1
            self.stats[f"ip_{src_ip}"] += 1

            info = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "src": src_ip,
                "dst": dst_ip,
                "protocol": protocol,
            }

            if TCP in packet:
                self.stats["tcp"] += 1
                info["sport"] = packet[TCP].sport
                info["dport"] = packet[TCP].dport
                info["proto"] = "TCP"
                self._parse_tcp_payload(packet, info)

            elif UDP in packet:
                self.stats["udp"] += 1
                info["sport"] = packet[UDP].sport
                info["dport"] = packet[UDP].dport
                info["proto"] = "UDP"

            if self.verbose:
                self._print_packet(info)

            return info
        return None

    def _parse_tcp_payload(self, packet, info):
        """Парсинг TCP payload (HTTP и т.д.)."""
        if Raw in packet:
            payload = packet[Raw].load
            try:
                text = payload.decode("utf-8", errors="ignore")
                if "HTTP" in text:
                    self.stats["http"] += 1
                    self._parse_http(text, info)
            except Exception:
                pass

    def _parse_http(self, text, info):
        """Извлечение HTTP информации."""
        lines = text.split("\r\n")
        if lines:
            info["http_line"] = lines[0][:80]
            for line in lines[1:10]:
                if line.lower().startswith("host:"):
                    info["host"] = line.split(":", 1)[1].strip()
                    break

    def _print_packet(self, info):
        """Вывод информации о пакете."""
        proto = info.get("proto", "IP")
        src = info["src"]
        dst = info["dst"]
        time_str = info["time"]

        if "sport" in info:
            port_info = f":{info['sport']} -> {dst}:{info['dport']}"
        else:
            port_info = f" -> {dst}"

        line = f"[{time_str}] {proto} {src}{port_info}"
        if "http_line" in info:
            line += f" | {info['http_line'][:50]}..."
        if "host" in info:
            line += f" | Host: {info['host']}"

        print(line)

    def start(self, count=0, filter_expr=None):
        """Запуск захвата трафика."""
        print(f"Запуск парсера трафика... (Ctrl+C для остановки)")
        print(f"Интерфейс: {self.interface or 'по умолчанию'}")
        if filter_expr:
            print(f"Фильтр: {filter_expr}")
        print("-" * 60)

        try:
            sniff(
                iface=self.interface,
                prn=self._parse_packet,
                count=count,
                filter=filter_expr,
                store=False,
                stop_filter=lambda p: not self.running,
            )
        except PermissionError:
            print("Ошибка: для захвата трафика нужны права root (sudo)")
            sys.exit(1)
        except KeyboardInterrupt:
            pass
        finally:
            self._print_stats()

    def _print_stats(self):
        """Вывод статистики."""
        print("\n" + "=" * 60)
        print("СТАТИСТИКА ТРАФИКА")
        print("=" * 60)
        print(f"Всего пакетов: {self.stats['total']}")
        print(f"TCP: {self.stats['tcp']} | UDP: {self.stats['udp']} | HTTP: {self.stats['http']}")
        print("=" * 60)

    def stop(self):
        """Остановка парсера."""
        self.running = False


def main():
    parser = argparse.ArgumentParser(description="Бот для парсинга сетевого трафика")
    parser.add_argument(
        "-i", "--interface",
        help="Сетевой интерфейс (eth0, wlan0 и т.д.)",
        default=None,
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Количество пакетов для захвата (0 = бесконечно)",
    )
    parser.add_argument(
        "-f", "--filter",
        help="Фильтр BPF (например: tcp port 80, host 8.8.8.8)",
        default=None,
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Только статистика, без вывода пакетов",
    )

    args = parser.parse_args()

    traffic_parser = TrafficParser(interface=args.interface, verbose=not args.quiet)

    def signal_handler(sig, frame):
        traffic_parser.stop()

    signal.signal(signal.SIGINT, signal_handler)

    traffic_parser.start(count=args.count, filter_expr=args.filter)


if __name__ == "__main__":
    main()
