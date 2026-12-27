"""Wave 2 tests: pure-offline netlist/BOM parsing, .ioc <-> netlist pinout sync, LCEDA Pro & KiCad adapters."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.packs.embedded.adapters import (  # noqa: E402
    KicadCliAdapter,
    LcedaProAdapter,
    build_default_registry,
    eda_offline,
)


def _sample_ioc(*, swd_ok: bool = True, include_pb0: bool = False) -> str:
    lines = [
        "Mcu.Family=STM32F4",
        "Mcu.Name=STM32F407VETx",
        "Mcu.UserName=STM32F407VET6",
        "Mcu.IP0=USART1",
        "Mcu.IP1=I2C1",
        "PA9.Signal=USART1_TX",
        "PA10.Signal=USART1_RX",
        "PB6.Signal=I2C1_SCL",
        "PB7.Signal=I2C1_SDA",
        f"PA13.Signal={'SYS_JTMS-SWDIO' if swd_ok else 'GPIO_Output'}",
        "PA14.Signal=SYS_JTCK-SWCLK",
    ]
    if include_pb0:
        lines.append("PB0.Signal=GPIO_Output")
    return "\n".join(lines) + "\n"


def _sample_netlist_json(*, faulty: bool) -> dict:
    uart_peer_on_tx = "TX" if faulty else "RX"
    uart_peer_on_rx = "RX" if faulty else "TX"
    nets = [
        {
            "name": "UART1_TX_NET",
            "nodes": [
                {"ref": "U1", "pin": "68", "pin_name": "PA9"},
                {"ref": "U2", "pin": "2", "pin_name": uart_peer_on_tx},
            ],
        },
        {
            "name": "UART1_RX_NET",
            "nodes": [
                {"ref": "U1", "pin": "69", "pin_name": "PA10"},
                {"ref": "U2", "pin": "3", "pin_name": uart_peer_on_rx},
            ],
        },
        {
            "name": "I2C1_SCL",
            "nodes": [
                {"ref": "U1", "pin": "92", "pin_name": "PB6"},
                *([] if faulty else [{"ref": "R1", "pin": "1", "pin_name": "1"}]),
            ],
        },
        {
            "name": "I2C1_SDA",
            "nodes": [
                {"ref": "U1", "pin": "93", "pin_name": "PB7"},
                *([] if faulty else [{"ref": "R2", "pin": "1", "pin_name": "1"}]),
            ],
        },
        {"name": "SWDIO", "nodes": [{"ref": "U1", "pin": "72", "pin_name": "PA13"}, {"ref": "J1", "pin": "2"}]},
        {"name": "SWCLK", "nodes": [{"ref": "U1", "pin": "76", "pin_name": "PA14"}, {"ref": "J1", "pin": "4"}]},
        {
            "name": "NRST",
            "nodes": [
                {"ref": "U1", "pin": "14", "pin_name": "NRST"},
                *([] if faulty else [{"ref": "C1", "pin": "1"}, {"ref": "R3", "pin": "1"}]),
            ],
        },
        {
            "name": "BOOT0",
            "nodes": [
                {"ref": "U1", "pin": "94", "pin_name": "BOOT0"},
                *([] if faulty else [{"ref": "R4", "pin": "1"}]),
            ],
        },
    ]
    if not faulty:
        nets.extend(
            [
                {
                    "name": "3V3",
                    "nodes": [{"ref": "R1", "pin": "2"}, {"ref": "R2", "pin": "2"}, {"ref": "R3", "pin": "2"}],
                },
                {
                    "name": "GND",
                    "nodes": [{"ref": "C1", "pin": "2"}, {"ref": "R4", "pin": "2"}],
                },
            ]
        )
    return {
        "components": [
            {"ref": "U1", "value": "STM32F407VET6", "footprint": "LQFP-100"},
            {"ref": "U2", "value": "CH340C", "footprint": "SOP-16"},
            {"ref": "R1", "value": "4.7k", "footprint": "0603"},
            {"ref": "R2", "value": "4.7k", "footprint": "0603"},
            {"ref": "R3", "value": "10k", "footprint": "0603"},
            {"ref": "R4", "value": "10k", "footprint": "0603"},
            {"ref": "C1", "value": "100nF", "footprint": "0603"},
        ],
        "nets": nets,
    }


def test_parse_netlist_formats_json_kicad_and_protel():
    # JSON
    j = eda_offline.parse_netlist(json.dumps(_sample_netlist_json(faulty=False)), filename="board.json")
    assert j["source_format"] == "json_netlist"
    assert j["stats"]["component_count"] == 7

    # KiCad S-expression .net
    knet = """
    (export (version "E")
      (components
        (comp (ref "U1") (value "STM32F407") (footprint "Package_QFP:LQFP-100"))
        (comp (ref "R1") (value "4.7k") (footprint "Resistor_SMD:R_0603")))
      (nets
        (net (code "1") (name "I2C1_SCL")
          (node (ref "U1") (pin "92") (pinfunction "PB6"))
          (node (ref "R1") (pin "1")))
        (net (code "2") (name "3V3")
          (node (ref "R1") (pin "2")))))
    """
    kp = eda_offline.parse_netlist(knet, filename="board.net")
    assert kp["source_format"] == "kicad_net"
    assert kp["stats"]["component_count"] == 2
    assert kp["stats"]["net_count"] == 2

    # Protel text netlist
    pnet = "[\nU1\nLQFP-100\nSTM32F407\n]\n(\nGND\nU1-1\nC1-2\n)\n"
    pp = eda_offline.parse_netlist(pnet, filename="board.net")
    assert pp["source_format"] == "protel_net"
    assert pp["stats"]["component_count"] == 1
    assert pp["nets"][0]["name"] == "GND"


def test_parse_bom_gbk_and_review_checks():
    bom_csv = (
        "位号,型号,封装,立创编号\n"
        "U1,STM32F407VET6,LQFP-100,C12345\n"
        "U2,CH340C,SOP-16,C84681\n"
        "C1,100nF,,C14663\n"
        "U1,DUP,LQFP-100,C12345\n"
    )
    res = eda_offline.parse_bom(bom_csv.encode("gb18030"), filename="bom.csv")
    codes = {i["code"] for i in res["issues"]}
    assert res["ok"] is False
    assert "duplicate_ref" in codes
    assert "missing_footprint" in codes
    assert "low_decoupling_caps" in codes


def test_check_pinout_sync_catches_all_five_fault_classes_and_passes_clean():
    bad = eda_offline.check_pinout_sync(
        _sample_ioc(swd_ok=False, include_pb0=True),
        json.dumps(_sample_netlist_json(faulty=True)),
    )
    codes = {i["code"] for i in bad["issues"]}
    assert bad["verdict"] == "fail"
    assert "pin_unconnected" in codes
    assert "uart_tx_rx_straight" in codes
    assert "i2c_missing_pullup" in codes
    assert "swd_conflict" in codes
    assert "missing_boot0_pulldown" in codes
    assert "missing_nrst_circuit" in codes

    good = eda_offline.check_pinout_sync(
        _sample_ioc(swd_ok=True, include_pb0=False),
        json.dumps(_sample_netlist_json(faulty=False)),
    )
    assert good["verdict"] == "pass"
    assert good["error_count"] == 0
    assert good["warning_count"] == 0


def test_lceda_and_kicad_adapters_offline_patch_and_bridge_token(tmp_path, monkeypatch):
    ioc_p = tmp_path / "demo.ioc"
    net_p = tmp_path / "board.json"
    proj_p = tmp_path / "demo.epro"
    ioc_p.write_text(_sample_ioc(swd_ok=True), encoding="utf-8")
    net_p.write_text(json.dumps(_sample_netlist_json(faulty=False)), encoding="utf-8")
    proj_p.write_text("orig-project", encoding="utf-8")

    # LCEDA Pro offline pinout check + non-destructive patch
    lceda = LcedaProAdapter()
    assert lceda.health()["offline_ready"] is True
    r_sync = lceda.invoke("eda.check_pinout_sync", {"ioc_path": str(ioc_p), "netlist_path": str(net_p)}, None)
    assert r_sync.ok is True

    r_patch = lceda.invoke(
        "eda.propose_patch",
        {
            "project_path": str(proj_p),
            "out_dir": str(tmp_path),
            "ops": [{"op": "add_resistor", "net": "I2C1_SCL", "value": "4.7k"}],
        },
        None,
    )
    assert r_patch.ok is True
    assert proj_p.read_text(encoding="utf-8") == "orig-project"
    assert Path(r_patch.artifacts[0]).is_file()

    # Local bridge HTTP call passes X-Bridge-Token
    seen_tok: list[str] = []

    class _H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or "0")
            if n:
                self.rfile.read(n)
            seen_tok.append(self.headers.get("X-Bridge-Token") or "")
            body = json.dumps({"ok": True, "summary": "erc clean"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("GK_LCEDA_BRIDGE_TOKEN", "secret-eda-tok")
        lc2 = LcedaProAdapter(host="127.0.0.1", port=port)
        r_erc = lc2.invoke("eda.run_erc", {"project_path": str(proj_p)}, None)
        assert r_erc.ok is True
        assert seen_tok == ["secret-eda-tok"]
    finally:
        srv.shutdown()
        srv.server_close()

    # KiCad CLI offline + missing CLI graceful degradation
    kc = KicadCliAdapter(binary=str(tmp_path / "missing_kicad_cli.exe"))
    assert kc.health()["available"] is False and kc.health()["offline_ready"] is True
    r_k_sync = kc.invoke("eda.check_pinout_sync", {"ioc_path": str(ioc_p), "netlist_path": str(net_p)}, None)
    assert r_k_sync.ok is True
    r_k_erc = kc.invoke("eda.run_erc", {"project_path": str(proj_p)}, None)
    assert r_k_erc.ok is False and r_k_erc.error_code == "tool_missing"

    # Default registry has all 4 adapters
    reg = build_default_registry(ROOT)
    assert {"keil_mdk", "serial_monitor", "kicad_cli", "lceda_pro_bridge"}.issubset(
        {a.adapter_id for a in reg.list_all()}
    )
