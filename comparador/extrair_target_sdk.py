#!/usr/bin/env python3
"""Extrai minSdk e targetSdk dos relatórios da SMALIRIS.

Lê os manifest_analysis.json (busca recursiva) e grava um CSV com as colunas
sha256;arquivo;min_sdk;target_sdk, usado para estratificar as métricas por
faixa de targetSdkVersion (estatistica_smaliris.py --sdk).

Uso (PowerShell, a partir da raiz do projeto):

    python comparador/extrair_target_sdk.py --smaliris output --saida target_sdk.csv

APKs sem targetSdk (ou minSdk) informado são gravados com o campo vazio e
listados como aviso no stderr.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path, PureWindowsPath
from typing import Any

COLUNAS = ["sha256", "arquivo", "min_sdk", "target_sdk"]


def _inteiro(valor: Any) -> int | None:
    if isinstance(valor, bool) or valor is None:
        return None
    try:
        return int(str(valor).strip())
    except ValueError:
        return None


def _nome_arquivo(relatorio: dict[str, Any], caminho: Path) -> str:
    apk_path = str(relatorio.get("apk_path") or "")
    if apk_path:
        # PureWindowsPath aceita tanto "\" quanto "/" como separador.
        return PureWindowsPath(apk_path).name
    return f"{caminho.parent.name}.apk"


def extrair(pasta: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Retorna as linhas do CSV (ordenadas por arquivo) e os avisos."""
    linhas: list[dict[str, Any]] = []
    avisos: list[str] = []
    vistos: dict[str, Path] = {}
    for caminho in sorted(pasta.rglob("manifest_analysis.json")):
        try:
            relatorio = json.loads(caminho.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as erro:
            avisos.append(f"{caminho}: não foi possível ler o relatório ({erro})")
            continue
        repro = relatorio.get("reproducibility") or {}
        sha256 = str(repro.get("apk_sha256") or "").strip().lower()
        arquivo = _nome_arquivo(relatorio, caminho)
        if not sha256:
            avisos.append(f"{arquivo}: relatório sem reproducibility.apk_sha256 ({caminho})")
        elif sha256 in vistos:
            avisos.append(
                f"{arquivo}: SHA-256 repetido, ignorado ({caminho}; já lido em {vistos[sha256]})"
            )
            continue
        else:
            vistos[sha256] = caminho
        sdk = relatorio.get("sdk") or {}
        min_sdk = _inteiro(sdk.get("min"))
        target_sdk = _inteiro(sdk.get("target"))
        if target_sdk is None:
            avisos.append(f"{arquivo}: targetSdk não informado")
        if min_sdk is None:
            avisos.append(f"{arquivo}: minSdk não informado")
        linhas.append(
            {
                "sha256": sha256,
                "arquivo": arquivo,
                "min_sdk": "" if min_sdk is None else min_sdk,
                "target_sdk": "" if target_sdk is None else target_sdk,
            }
        )
    linhas.sort(key=lambda linha: (str(linha["arquivo"]).casefold(), linha["sha256"]))
    return linhas, avisos


def gravar(linhas: list[dict[str, Any]], destino: Path) -> None:
    destino.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig para o Excel abrir acentos corretamente no Windows.
    with destino.open("w", newline="", encoding="utf-8-sig") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=COLUNAS, delimiter=";")
        escritor.writeheader()
        escritor.writerows(linhas)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--smaliris", type=Path, default=Path("output"),
                        help="Pasta com os manifest_analysis.json (padrão: output)")
    parser.add_argument("--saida", type=Path, default=Path("target_sdk.csv"),
                        help="CSV de saída (padrão: target_sdk.csv)")
    args = parser.parse_args(argv)

    if not args.smaliris.is_dir():
        print(f"[-] Pasta não encontrada: {args.smaliris}", file=sys.stderr)
        return 1
    linhas, avisos = extrair(args.smaliris)
    if not linhas:
        print(f"[-] Nenhum manifest_analysis.json encontrado em {args.smaliris}", file=sys.stderr)
        return 1
    gravar(linhas, args.saida)
    sem_target = sum(1 for linha in linhas if linha["target_sdk"] == "")
    print(f"[+] {len(linhas)} APK(s) gravados em {args.saida.resolve()}")
    print(f"    Sem targetSdk: {sem_target}")
    for aviso in avisos:
        print(f"    AVISO: {aviso}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
