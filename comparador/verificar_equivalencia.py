#!/usr/bin/env python3
"""Verifica se duas execuções produzem as mesmas classificações.

Compara, decisão a decisão (APK x categoria rotulada no gabarito), o valor
classificado para uma ferramenta em dois comparison_report.json. Também
compara todas as linhas do relatório (inclusive categorias não rotuladas).
Sai com código 0 se forem idênticas e 1 caso contrário.

    python comparador/verificar_equivalencia.py ^
        --base comparacao_com_gabarito_v1.0.1/comparison_report.json ^
        --novo comparacao_completa/comparison_report.json ^
        --gabarito comparador/ground_truth.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def presenca(valor: Any) -> bool:
    """Mesma regra de compare_results.detected_presence."""
    if isinstance(valor, dict):
        nomes = valor.get("names")
        if isinstance(nomes, list):
            return bool(nomes)
        return bool(valor.get("count"))
    return bool(valor)


def carregar(caminho: Path) -> dict[str, Any]:
    return json.loads(caminho.read_text(encoding="utf-8-sig"))


def linhas(relatorio: dict[str, Any], prefixo: str) -> dict[tuple[str, str], Any]:
    return {
        (str(row.get("sha256") or "").lower(), str(row.get("categoria_id") or "")): row.get(f"{prefixo}_valor")
        for row in relatorio.get("comparisons") or []
    }


def rotulos(caminho: Path) -> set[tuple[str, str]]:
    dados = carregar(caminho)
    chaves = set()
    for app in dados.get("apps") or []:
        sha = str(app.get("sha256") or "").lower()
        for categoria, bruto in (app.get("categories") or {}).items():
            esperado = bruto.get("expected") if isinstance(bruto, dict) else bruto
            if esperado is not None:
                chaves.add((sha, categoria))
    return chaves


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--novo", required=True, type=Path)
    parser.add_argument("--gabarito", required=True, type=Path)
    parser.add_argument("--ferramenta", choices=("smaliris", "mobsf"), default="smaliris")
    args = parser.parse_args(argv)

    base, novo = carregar(args.base), carregar(args.novo)
    lb, ln = linhas(base, args.ferramenta), linhas(novo, args.ferramenta)
    chaves = rotulos(args.gabarito)

    for nome, rel in (("base", base), ("novo", novo)):
        s = rel.get("summary") or {}
        print(f"{nome}: comparador {s.get('comparator_version')} | catálogo {s.get('catalog_version')} | "
              f"regra {s.get('regra_codigo_smaliris', 'fluxo_confirmado (implícita)')} | {s.get('generated_at')}")

    faltando = sorted(k for k in chaves if k not in lb or k not in ln)
    decisoes = sorted(k for k in chaves if k in lb and k in ln)
    diferentes = [k for k in decisoes if presenca(lb[k]) != presenca(ln[k])]
    print(f"\nDecisões rotuladas comparadas: {len(decisoes)} (sem par: {len(faltando)})")
    print(f"Classificações diferentes: {len(diferentes)}")
    for sha, cat in diferentes:
        print(f"  {sha[:12]}… {cat}: base={presenca(lb[(sha, cat)])} novo={presenca(ln[(sha, cat)])}")

    todas = sorted(set(lb) | set(ln))
    valores_diferentes = [k for k in todas if lb.get(k) != ln.get(k)]
    print(f"\nTodas as linhas ({len(todas)}): valores brutos diferentes = {len(valores_diferentes)}")
    for sha, cat in valores_diferentes[:20]:
        print(f"  {sha[:12]}… {cat}: base={lb.get((sha, cat))!r} novo={ln.get((sha, cat))!r}")

    identico = not diferentes and not faltando
    print("\nRESULTADO:", "IDÊNTICAS" if identico else "DIFERENTES")
    return 0 if identico else 1


if __name__ == "__main__":
    raise SystemExit(main())
