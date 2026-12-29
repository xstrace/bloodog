#!/usr/bin/env python3
"""
BloodDog — 轻量级 AD 域身份资产只读采集器 (跨平台 Python CLI)

特点：
  - 严格只读 (ldap3 read_only=True)，零写入、零终端扫描，不干扰生产域控
  - 自动分页 + 限流保护 + SD_FLAGS=0x07 兼容普通域账号读取 ACL
  - 导出压缩快照 (.json.gz) 或明文 (.json)，供浏览器前端纯本地可视化分析
"""

from __future__ import annotations

import argparse
import getpass
import gzip
import json
import logging
import sys
from pathlib import Path

from ldap_collector import CollectorConfig, SafeADCollector
from mock_generator import generate_mock_snapshot


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )


def _save_snapshot(snapshot: dict, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if output_path.suffix == ".gz":
        with gzip.open(output_path, "wb", compresslevel=6) as fh:
            fh.write(payload)
    else:
        output_path.write_bytes(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bloodog_collect.py",
        description="BloodDog — 轻量级 AD 域身份资产与安全风险只读采集器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "使用示例:\n"
            "  # 1. 连接域控 (推荐 LDAPS，密码交互输入)\n"
            "  python3 bloodog_collect.py -d corp.local --dc 10.0.0.10 -u audit_user -o corp_snapshot.json.gz\n\n"
            "  # 2. 如果测试环境仅开启明文 389 端口\n"
            "  python3 bloodog_collect.py -d corp.local --dc 10.0.0.10 -u audit_user --plaintext -o corp.json.gz\n\n"
            "  # 3. 无需真实域环境，生成逼真的模拟企业域快照用于前端演示\n"
            "  python3 bloodog_collect.py --mock -o demo_corp_snapshot.json.gz\n"
        ),
    )

    parser.add_argument("--mock", action="store_true", help="不连接真实域控，生成模拟企业 AD 快照用于测试/演示")
    parser.add_argument("-d", "--domain", help="AD 域名 (例如 corp.local)")
    parser.add_argument("--dc", help="域控 IP 或主机名 (例如 10.0.0.10 或 dc01.corp.local)")
    parser.add_argument("-u", "--username", help="普通只读域账号 (如 audit_user 或 CORP\\audit_user)")
    parser.add_argument("-p", "--password", help="域账号密码 (不填则安全交互输入，推荐省略)")
    parser.add_argument("-o", "--output", default="ad_snapshot.json.gz", help="输出快照路径 (.json.gz 或 .json)")

    conn_group = parser.add_argument_group("连接与域控保护选项")
    conn_group.add_argument("--port", type=int, help="自定义 LDAP 端口 (默认 LDAPS=636, LDAP=389)")
    conn_group.add_argument("--starttls", action="store_true", help="在 389 端口使用 StartTLS 加密")
    conn_group.add_argument("--plaintext", action="store_true", help="使用明文 LDAP (389)，仅建议在隔离测试环境使用")
    conn_group.add_argument("--verify-tls", action="store_true", help="严格校验证书链 (默认跳过域内自签名证书校验)")
    conn_group.add_argument("--auth", choices=["auto", "ntlm", "simple"], default="auto", help="LDAP 认证方式 (默认 auto)")
    conn_group.add_argument("--base-dn", help="自定义 Base DN (默认自动从 RootDSE 获取)")
    conn_group.add_argument("--page-size", type=int, default=500, help="分页大小，默认 500 (防止域控单次压力过大)")
    conn_group.add_argument("--delay", type=float, default=0.05, help="分页间隔限流秒数，默认 0.05s")
    conn_group.add_argument("--max-objects", type=int, default=100_000, help="单次最大采集对象数保护上限，默认 100000")
    conn_group.add_argument("-v", "--verbose", action="store_true", help="输出详细调试日志")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    logger = logging.getLogger("bloodog.cli")

    output_path = Path(args.output)

    if args.mock:
        domain = args.domain or "CORP.LOCAL"
        logger.info("正在生成模拟企业 AD 快照 (%s)...", domain)
        snapshot = generate_mock_snapshot(domain=domain)
        _save_snapshot(snapshot, output_path)
        size_kb = output_path.stat().st_size / 1024
        logger.info(
            "模拟快照已生成: %s (%.1f KB, %d 节点, %d 关系边)",
            output_path,
            size_kb,
            len(snapshot["nodes"]),
            len(snapshot["edges"]),
        )
        return 0

    missing = [flag for flag, val in [("-d/--domain", args.domain), ("--dc", args.dc), ("-u/--username", args.username)] if not val]
    if missing:
        parser.error(f"连接真实 AD 需要提供参数: {', '.join(missing)} (或使用 --mock 生成演示数据)")

    password = args.password
    if password is None:
        password = getpass.getpass(f"请输入域账号 {args.username} 的密码: ")

    use_ldaps = not args.plaintext and not args.starttls
    if args.plaintext:
        logger.warning("当前使用明文 LDAP (389)，建议生产环境使用默认 LDAPS (636) 或 --starttls。")

    config = CollectorConfig(
        dc_host=args.dc,
        domain=args.domain,
        username=args.username,
        password=password,
        port=args.port,
        use_ldaps=use_ldaps,
        use_starttls=args.starttls,
        insecure_tls=not args.verify_tls,
        auth_method=args.auth,
        page_size=max(50, min(args.page_size, 1000)),
        throttle_seconds=max(0.0, args.delay),
        max_objects=max(100, args.max_objects),
        base_dn=args.base_dn,
    )

    try:
        collector = SafeADCollector(config)
        snapshot = collector.collect()
    except Exception as exc:
        logger.error("采集失败: %s", exc)
        return 1

    _save_snapshot(snapshot, output_path)
    size_kb = output_path.stat().st_size / 1024
    logger.info("快照已保存至: %s (%.1f KB)", output_path.resolve(), size_kb)
    logger.info("请打开 BloodDog 前端页面，将此文件拖入即可进行本地可视化安全分析。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
