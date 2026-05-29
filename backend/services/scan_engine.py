import subprocess
import socket
import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from services.progress import publish_progress

logger = logging.getLogger(__name__)


def _tcp_probe(ip: str, port: int, timeout: float = 0.8) -> bool:
    """尝试 TCP 连接探测主机存活"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()
        return result == 0
    except Exception:
        return False


def alive_check(targets: list) -> list:
    """检测目标列表中的存活主机 — 优化版：更大并发、更短超时"""
    ips = set()
    for t in targets:
        t = t.strip()
        try:
            net = ipaddress.ip_network(t, strict=False)
            for h in net.hosts():
                ips.add(str(h))
            if net.prefixlen == 32:
                ips.add(str(net.network_address))
        except ValueError:
            ips.add(t)
    if not ips:
        return []

    alive = set()
    ip_list = sorted(ips)
    total = len(ip_list)

    # 动态调整并发参数
    if total <= 64:
        icmp_batch = 64
        tcp_workers = 64
    elif total <= 256:
        icmp_batch = 128
        tcp_workers = 128
    else:
        icmp_batch = 128
        tcp_workers = 200  # /24+ 子网用更大并发

    logger.info(f"alive_check: {total} targets, icmp_batch={icmp_batch}, tcp_workers={tcp_workers}")

    # 第一阶段: ICMP ping（更大批次并行）
    for batch_start in range(0, len(ip_list), icmp_batch):
        batch = ip_list[batch_start:batch_start + icmp_batch]
        procs = []
        for ip in batch:
            p = subprocess.Popen(
                ["ping", "-c", "1", "-W", "1", ip],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            procs.append((ip, p))
        for ip, p in procs:
            try:
                p.wait(timeout=2)
                if p.returncode == 0:
                    alive.add(ip)
            except subprocess.TimeoutExpired:
                p.kill()

    # 第二阶段: TCP 探测（更大并发、更短超时）
    remaining = ips - alive
    if remaining:
        probe_ports = [22, 80, 443, 8080]  # 增加常用端口
        tcp_alive = set()

        def probe_host(ip: str) -> tuple:
            for port in probe_ports:
                if _tcp_probe(ip, port, timeout=0.8):  # 0.8s 超时（原 1.0s）
                    return (ip, True)
            return (ip, False)

        with ThreadPoolExecutor(max_workers=tcp_workers) as executor:
            futures = {executor.submit(probe_host, ip): ip for ip in remaining}
            for future in as_completed(futures):
                try:
                    ip, is_alive = future.result()
                    if is_alive:
                        tcp_alive.add(ip)
                except Exception:
                    pass

        alive |= tcp_alive

    logger.info(f"alive_check: {len(alive)}/{total} hosts alive")
    return sorted(alive)


def start_scan(task_id: str):
    from tasks.scan_tasks import run_scan
    run_scan.delay(task_id)


def stop_scan(task_id: str):
    from tasks.celery_app import app
    app.control.revoke(task_id, terminate=True)


def get_status(task_id: str) -> dict | None:
    from tasks.celery_app import get_redis
    import json
    r = get_redis()
    data = r.get(f"scan:{task_id}:last_progress")
    if data:
        return json.loads(data)
    return None
