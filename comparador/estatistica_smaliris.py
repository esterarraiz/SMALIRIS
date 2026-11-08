#!/usr/bin/env python3
"""
estatistica_smaliris.py — Análise estatística do experimento da SMALIRIS.

Lê um ou mais comparison_report.json gerados pelo comparador e o
ground_truth.json, e calcula:

  * métricas (P, R, F1, acurácia) por configuração, geral / por escopo /
    por categoria, com IC 95% por bootstrap percentil reamostrando APKs;
  * teste de McNemar exato entre pares de configurações (H1, H2);
  * IC 95% de ΔF1 por bootstrap pareado (H3);
  * teste binomial exato no subcorpus de pares vulnerável/corrigido (H4);
  * correção de Holm sobre os p-valores;
  * estratificação opcional por faixa de targetSdkVersion;
  * tabelas LaTeX prontas para colar no TCC.

Usa apenas a biblioteca padrão do Python (3.9+).

Exemplos
--------
Comparação atual (SMALIRIS × MobSF a partir de um único relatório):

    python estatistica_smaliris.py \
        --gabarito comparador/ground_truth.json \
        --config C1=comparacao/comparison_report.json:SMALIRIS \
        --config C3=comparacao/comparison_report.json:MobSF \
        --comparar C1,C3 \
        --saida resultados_estatistica

Com a ablação (rode o comparador também sobre a saída da SMALIRIS sem
fluxo de dados, gerando um segundo relatório):

    python estatistica_smaliris.py \
        --gabarito comparador/ground_truth.json \
        --config C1=comparacao_completa/comparison_report.json:SMALIRIS \
        --config C2=comparacao_sem_fluxo/comparison_report.json:SMALIRIS \
        --config C3=comparacao_completa/comparison_report.json:MobSF \
        --comparar C1,C3 \
        --comparar C1,C2:codigo \
        --sdk target_sdk.csv \
        --pares pares_validacao.csv \
        --saida resultados_estatistica

Formatos dos arquivos opcionais (separador ; ou ,):

  target_sdk.csv       sha256;target_sdk
  pares_validacao.csv  par_id;categoria;versao;previsto;validacao_registrada
                       (versao = vulneravel | corrigida; demais = true/false)
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

# Categorias de código (as demais são de manifesto). Usado só se o
# relatório não trouxer o campo "escopo".
CATEGORIAS_CODIGO = {"SQL_INJECTION_RISK", "WEBVIEW_UNTRUSTED_URL", "COMMAND_EXECUTION"}

ESCOPOS = {"geral": None, "manifesto": "manifest", "codigo": "code"}

FAIXAS_SDK = [("<=27", 0, 27), ("28-30", 28, 30), (">=31", 31, 10_000)]


# ---------------------------------------------------------------------------
# Leitura
# ---------------------------------------------------------------------------

def as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in {"true", "1", "sim", "yes", "s", "y", "verdadeiro"}:
        return True
    if s in {"false", "0", "nao", "não", "no", "n", "falso"}:
        return False
    return None


def detected_presence(value: Any) -> bool:
    """Mesma regra do compare_results.py."""
    if isinstance(value, dict):
        names = value.get("names")
        if isinstance(names, list):
            return bool(names)
        return bool(value.get("count"))
    return bool(value)


def normalizar_escopo(row: dict[str, Any]) -> str:
    esc = str(row.get("escopo") or "").lower()
    if esc.startswith("manifest"):
        return "manifest"
    if esc in {"code", "codigo", "código", "smali"}:
        return "code"
    return "code" if row.get("categoria_id") in CATEGORIAS_CODIGO else "manifest"


def carregar_gabarito(path: Path) -> dict[tuple[str, str], bool]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    gab: dict[tuple[str, str], bool] = {}
    for app in data.get("apps") or []:
        sha = str(app.get("sha256") or "").lower()
        for cat, raw in (app.get("categories") or {}).items():
            exp = as_bool(raw.get("expected") if isinstance(raw, dict) else raw)
            if sha and exp is not None:
                gab[(sha, cat)] = exp
    return gab


def carregar_config(spec: str, gab: dict[tuple[str, str], bool]) -> tuple[str, list[dict[str, Any]]]:
    """spec = NOME=caminho/report.json:FERRAMENTA (FERRAMENTA = SMALIRIS | MobSF)."""
    try:
        nome, resto = spec.split("=", 1)
        caminho, ferramenta = resto.rsplit(":", 1)
    except ValueError:
        sys.exit(f"--config inválido: {spec!r} (use NOME=report.json:SMALIRIS|MobSF)")
    prefixo = {"smaliris": "smaliris", "mobsf": "mobsf"}.get(ferramenta.lower())
    if not prefixo:
        sys.exit(f"Ferramenta desconhecida em {spec!r}: use SMALIRIS ou MobSF")

    report = json.loads(Path(caminho).read_text(encoding="utf-8-sig"))
    decisoes = []
    for row in report.get("comparisons") or []:
        if row.get("comparavel") is False:
            continue
        sha = str(row.get("sha256") or "").lower()
        cat = str(row.get("categoria_id") or "")
        if (sha, cat) not in gab:
            continue
        if not row.get(f"{prefixo}_suporta") or row.get(f"{prefixo}_valor") is None:
            continue
        decisoes.append({
            "sha": sha,
            "cat": cat,
            "escopo": normalizar_escopo(row),
            "previsto": detected_presence(row[f"{prefixo}_valor"]),
            "esperado": gab[(sha, cat)],
        })
    if not decisoes:
        sys.exit(f"Nenhuma decisão encontrada para {spec!r}")
    return nome.strip(), decisoes


def ler_csv(path: Path) -> list[dict[str, str]]:
    texto = path.read_text(encoding="utf-8-sig")
    delim = ";" if texto.count(";") >= texto.count(",") else ","
    return [{k.strip().lower(): (v or "").strip() for k, v in r.items()}
            for r in csv.DictReader(texto.splitlines(), delimiter=delim)]


# ---------------------------------------------------------------------------
# Métricas
# ---------------------------------------------------------------------------

def contar(decs: list[dict[str, Any]]) -> dict[str, int]:
    c = {"vp": 0, "fp": 0, "fn": 0, "vn": 0}
    for d in decs:
        p, e = d["previsto"], d["esperado"]
        c["vp" if p and e else "fp" if p else "fn" if e else "vn"] += 1
    return c


def metricas(c: dict[str, int]) -> dict[str, float | None]:
    vp, fp, fn, vn = c["vp"], c["fp"], c["fn"], c["vn"]
    p = vp / (vp + fp) if vp + fp else None
    r = vp / (vp + fn) if vp + fn else None
    f1 = 2 * p * r / (p + r) if p is not None and r is not None and p + r else (
        0.0 if p is not None and r is not None else None)
    n = vp + fp + fn + vn
    a = (vp + vn) / n if n else None
    return {"precisao": p, "revocacao": r, "f1": f1, "acuracia": a}


def filtrar(decs, escopo=None, cat=None, shas=None):
    return [d for d in decs
            if (escopo is None or d["escopo"] == escopo)
            and (cat is None or d["cat"] == cat)
            and (shas is None or d["sha"] in shas)]


def por_apk(decs: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    g: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in decs:
        g[d["sha"]].append(d)
    return g


def percentil(valores: list[float], q: float) -> float:
    v = sorted(valores)
    k = (len(v) - 1) * q
    f, c = math.floor(k), math.ceil(k)
    return v[f] if f == c else v[f] + (v[c] - v[f]) * (k - f)


def amostras_bootstrap(apks: list[str], b: int, rng: random.Random) -> list[list[str]]:
    n = len(apks)
    return [[apks[rng.randrange(n)] for _ in range(n)] for _ in range(b)]


def ic_bootstrap(grupos, amostras, nome_metrica):
    vals = []
    for amostra in amostras:
        decs = [d for sha in amostra for d in grupos.get(sha, [])]
        m = metricas(contar(decs))[nome_metrica]
        if m is not None:
            vals.append(m)
    if len(vals) < 0.5 * len(amostras):
        return None
    return percentil(vals, 0.025), percentil(vals, 0.975)


# ---------------------------------------------------------------------------
# Testes
# ---------------------------------------------------------------------------

def binom_cdf(k: int, n: int, p: float = 0.5) -> float:
    return sum(math.comb(n, i) * p**i * (1 - p)**(n - i) for i in range(k + 1))


def mcnemar_exato(dec_a, dec_b) -> dict[str, Any]:
    """b = só A acerta; c = só B acerta (pareando por APK × categoria)."""
    idx_b = {(d["sha"], d["cat"]): d for d in dec_b}
    b = c = n_par = 0
    for d in dec_a:
        o = idx_b.get((d["sha"], d["cat"]))
        if o is None:
            continue
        n_par += 1
        ok_a = d["previsto"] == d["esperado"]
        ok_b = o["previsto"] == o["esperado"]
        b += ok_a and not ok_b
        c += ok_b and not ok_a
    n = b + c
    p = 1.0 if n == 0 else min(1.0, 2 * binom_cdf(min(b, c), n))
    return {"pareadas": n_par, "b_so_A": b, "c_so_B": c, "p": p}


def binomial_maior(k: int, n: int, p0: float) -> float:
    """P(X >= k) para X ~ Bin(n, p0) — teste unilateral."""
    return 1.0 - binom_cdf(k - 1, n, p0) if k > 0 else 1.0


def holm(pvals: list[float]) -> list[float]:
    m = len(pvals)
    ordem = sorted(range(m), key=lambda i: pvals[i])
    ajust = [0.0] * m
    acumulado = 0.0
    for pos, i in enumerate(ordem):
        acumulado = max(acumulado, min(1.0, (m - pos) * pvals[i]))
        ajust[i] = acumulado
    return ajust


# ---------------------------------------------------------------------------
# Formatação
# ---------------------------------------------------------------------------

def pct(v: float | None) -> str:
    return "--" if v is None else f"{100 * v:.2f}".replace(".", ",")


def pct_ic(v, ic) -> str:
    if v is None:
        return "--"
    if ic is None:
        return pct(v)
    return f"{pct(v)} [{pct(ic[0])}; {pct(ic[1])}]"


def fmt_p(p: float) -> str:
    return "< 0,001" if p < 0.001 else f"{p:.3f}".replace(".", ",")


def tex_escape(s: str) -> str:
    return s.replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


# ---------------------------------------------------------------------------
# Principal
# ---------------------------------------------------------------------------

def _saida_utf8() -> None:
    """Evita UnicodeEncodeError (Δ, α, ×) quando a saída é redirecionada no
    Windows, onde o padrão é cp1252."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main(argv=None) -> int:
    _saida_utf8()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gabarito", required=True, type=Path)
    ap.add_argument("--config", action="append", required=True,
                    help="NOME=caminho/comparison_report.json:SMALIRIS|MobSF (repetível)")
    ap.add_argument("--comparar", action="append", default=[],
                    help="A,B[:geral|manifesto|codigo] (repetível)")
    ap.add_argument("--sdk", type=Path, help="CSV sha256;target_sdk para estratificação")
    ap.add_argument("--pares", type=Path, help="CSV do subcorpus de pares (H4)")
    ap.add_argument("--p0-pares", type=float, default=0.25,
                    help="probabilidade de distinção ao acaso nos pares (padrão 0,25)")
    ap.add_argument("--bootstrap", type=int, default=10_000)
    ap.add_argument("--semente", type=int, default=2026)
    ap.add_argument("--alfa", type=float, default=0.05)
    ap.add_argument("--saida", type=Path, default=Path("resultados_estatistica"))
    args = ap.parse_args(argv)

    gab = carregar_gabarito(args.gabarito)
    configs: dict[str, list[dict[str, Any]]] = {}
    for spec in args.config:
        nome, decs = carregar_config(spec, gab)
        configs[nome] = decs

    apks = sorted({sha for decs in configs.values() for sha in (d["sha"] for d in decs)})
    rng = random.Random(args.semente)
    amostras = amostras_bootstrap(apks, args.bootstrap, rng)
    args.saida.mkdir(parents=True, exist_ok=True)

    print(f"Gabarito: {len(gab)} rótulos | APKs: {len(apks)} | bootstrap: {args.bootstrap} (semente {args.semente})\n")

    # ---- Métricas por configuração ---------------------------------------
    linhas_met = []
    categorias = sorted({d["cat"] for decs in configs.values() for d in decs})
    for nome, decs in configs.items():
        recortes = [(r, ESCOPOS[r], None) for r in ESCOPOS] + [(f"cat:{c}", None, c) for c in categorias]
        for rotulo, escopo, cat in recortes:
            sub = filtrar(decs, escopo, cat)
            if not sub:
                continue
            c = contar(sub)
            m = metricas(c)
            grupos = por_apk(sub)
            ics = {k: (ic_bootstrap(grupos, amostras, k) if not cat else None) for k in m}
            linhas_met.append({"config": nome, "recorte": rotulo, "n": len(sub), **c,
                               **{k: m[k] for k in m},
                               **{f"{k}_ic": ics[k] for k in m}})

    print("== Métricas (IC 95% bootstrap por APK) ==")
    print(f"{'config':<6} {'recorte':<10} {'n':>4} {'VP':>4} {'FP':>4} {'FN':>4} {'VN':>4}  "
          f"{'Precisão':<26} {'Revocação':<26} {'F1':<26} Acurácia")
    for l in linhas_met:
        if l["recorte"].startswith("cat:"):
            continue
        print(f"{l['config']:<6} {l['recorte']:<10} {l['n']:>4} {l['vp']:>4} {l['fp']:>4} {l['fn']:>4} {l['vn']:>4}  "
              f"{pct_ic(l['precisao'], l['precisao_ic']):<26} {pct_ic(l['revocacao'], l['revocacao_ic']):<26} "
              f"{pct_ic(l['f1'], l['f1_ic']):<26} {pct_ic(l['acuracia'], l['acuracia_ic'])}")
    print()

    with (args.saida / "metricas.csv").open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["config", "recorte", "n", "vp", "fp", "fn", "vn",
                    "precisao", "precisao_ic_inf", "precisao_ic_sup",
                    "revocacao", "revocacao_ic_inf", "revocacao_ic_sup",
                    "f1", "f1_ic_inf", "f1_ic_sup", "acuracia", "acuracia_ic_inf", "acuracia_ic_sup"])
        for l in linhas_met:
            row = [l["config"], l["recorte"], l["n"], l["vp"], l["fp"], l["fn"], l["vn"]]
            for k in ("precisao", "revocacao", "f1", "acuracia"):
                ic = l[f"{k}_ic"] or (None, None)
                row += [l[k], ic[0], ic[1]]
            w.writerow(row)

    # ---- Comparações (McNemar + ΔF1) -------------------------------------
    testes = []
    for spec in args.comparar:
        par, _, rec = spec.partition(":")
        rec = rec or "geral"
        if rec not in ESCOPOS:
            sys.exit(f"Recorte inválido em --comparar {spec!r}")
        a, b = [x.strip() for x in par.split(",")]
        if a not in configs or b not in configs:
            sys.exit(f"Configuração não definida em --comparar {spec!r}")
        da = filtrar(configs[a], ESCOPOS[rec])
        db = filtrar(configs[b], ESCOPOS[rec])
        mc = mcnemar_exato(da, db)

        ga, gb = por_apk(da), por_apk(db)
        f1a = metricas(contar(da))["f1"]
        f1b = metricas(contar(db))["f1"]
        deltas = []
        for amostra in amostras:
            fa = metricas(contar([d for s in amostra for d in ga.get(s, [])]))["f1"]
            fb = metricas(contar([d for s in amostra for d in gb.get(s, [])]))["f1"]
            if fa is not None and fb is not None:
                deltas.append(fa - fb)
        ic_delta = (percentil(deltas, 0.025), percentil(deltas, 0.975)) if len(deltas) >= 0.5 * len(amostras) else None
        testes.append({"tipo": "McNemar", "A": a, "B": b, "recorte": rec, **mc,
                       "f1_A": f1a, "f1_B": f1b,
                       "delta_f1": None if f1a is None or f1b is None else f1a - f1b,
                       "delta_ic": ic_delta, "bootstrap_validos": len(deltas)})

    # ---- Pares vulnerável/corrigido (H4) ---------------------------------
    pares_res = None
    if args.pares:
        por_par: dict[str, dict[str, dict[str, str]]] = defaultdict(dict)
        for r in ler_csv(args.pares):
            por_par[r["par_id"]][r["versao"].lower()] = r
        estrita = anotada = completos = 0
        for pid, versoes in por_par.items():
            v, c = versoes.get("vulneravel"), versoes.get("corrigida")
            if not v or not c:
                print(f"Aviso: par {pid} incompleto, ignorado", file=sys.stderr)
                continue
            completos += 1
            v_ok = as_bool(v["previsto"]) is True
            c_neg = as_bool(c["previsto"]) is False
            c_anot = as_bool(c["previsto"]) is True and as_bool(c.get("validacao_registrada")) is True
            estrita += v_ok and c_neg
            anotada += v_ok and (c_neg or c_anot)
        p_h4 = binomial_maior(estrita, completos, args.p0_pares) if completos else 1.0
        pares_res = {"pares": completos, "estrita": estrita, "anotada": anotada, "p": p_h4}
        testes.append({"tipo": "Binomial", "A": "pares", "B": f"p0={args.p0_pares}", "recorte": "pares",
                       "pareadas": completos, "b_so_A": estrita, "c_so_B": None, "p": p_h4,
                       "f1_A": None, "f1_B": None, "delta_f1": None, "delta_ic": None, "bootstrap_validos": None})

    if testes:
        ajust = holm([t["p"] for t in testes])
        for t, pa in zip(testes, ajust):
            t["p_holm"] = pa
            t["rejeita_H0"] = pa < args.alfa

        print(f"== Testes de hipótese (α = {args.alfa}, correção de Holm) ==")
        for t in testes:
            if t["tipo"] == "McNemar":
                print(f"{t['A']} × {t['B']} [{t['recorte']}]: decisões pareadas={t['pareadas']}, "
                      f"só {t['A']} acerta (b)={t['b_so_A']}, só {t['B']} acerta (c)={t['c_so_B']}, "
                      f"p={fmt_p(t['p'])}, p_Holm={fmt_p(t['p_holm'])} -> "
                      f"{'rejeita H0' if t['rejeita_H0'] else 'não rejeita H0'}")
                print(f"    F1 {t['A']}={pct(t['f1_A'])}  F1 {t['B']}={pct(t['f1_B'])}  "
                      f"ΔF1={pct(t['delta_f1'])} p.p.  IC95%={pct_ic(t['delta_f1'], t['delta_ic']).split(' ', 1)[-1]}"
                      f"  ({'IC exclui 0' if t['delta_ic'] and (t['delta_ic'][0] > 0 or t['delta_ic'][1] < 0) else 'IC contém 0'})")
            else:
                print(f"Pares vulnerável/corrigido: {pares_res['pares']} pares, distinção estrita={pares_res['estrita']}, "
                      f"anotada={pares_res['anotada']}, p={fmt_p(t['p'])}, p_Holm={fmt_p(t['p_holm'])} -> "
                      f"{'rejeita H0' if t['rejeita_H0'] else 'não rejeita H0'}")
        print()

        with (args.saida / "testes.csv").open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(["tipo", "A", "B", "recorte", "pareadas", "b", "c", "p", "p_holm", "rejeita_H0",
                        "f1_A", "f1_B", "delta_f1", "delta_ic_inf", "delta_ic_sup"])
            for t in testes:
                ic = t["delta_ic"] or (None, None)
                w.writerow([t["tipo"], t["A"], t["B"], t["recorte"], t["pareadas"], t["b_so_A"], t["c_so_B"],
                            t["p"], t["p_holm"], t["rejeita_H0"], t["f1_A"], t["f1_B"], t["delta_f1"], ic[0], ic[1]])

    # ---- Estratificação por targetSdk ------------------------------------
    linhas_sdk = []
    if args.sdk:
        sdk = {r["sha256"].lower(): int(r["target_sdk"]) for r in ler_csv(args.sdk) if r.get("target_sdk")}
        print("== Categorias de manifesto por faixa de targetSdkVersion ==")
        for faixa, lo, hi in FAIXAS_SDK:
            shas = {s for s, v in sdk.items() if lo <= v <= hi}
            for nome, decs in configs.items():
                sub = filtrar(decs, "manifest", shas=shas)
                if not sub:
                    continue
                c = contar(sub)
                m = metricas(c)
                linhas_sdk.append({"faixa": faixa, "config": nome, "apks": len({d['sha'] for d in sub}), **c, **m})
                print(f"  targetSdk {faixa:<6} {nome:<6} APKs={linhas_sdk[-1]['apks']:>2}  "
                      f"P={pct(m['precisao'])}  R={pct(m['revocacao'])}  F1={pct(m['f1'])}")
        sem_sdk = set(apks) - set(sdk)
        if sem_sdk:
            print(f"  Aviso: {len(sem_sdk)} APK(s) sem targetSdk no CSV")
        print()
        with (args.saida / "estratificacao_sdk.csv").open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=list(linhas_sdk[0]) if linhas_sdk else ["faixa"], delimiter=";")
            w.writeheader()
            w.writerows(linhas_sdk)

    # ---- Tabelas LaTeX ---------------------------------------------------
    tex = []
    tex.append("% Gerado por estatistica_smaliris.py — valores em %; IC 95% por bootstrap percentil\n")
    tex.append(r"""\begin{table}[htbp]
  \centering
  \caption{Métricas por configuração, com intervalos de confiança de 95\%%.}
  \label{tab:metricas-ic}
  \footnotesize
  \begin{tabular}{l l c c c c}
    \hline
    \textbf{Config.} & \textbf{Recorte} & \textbf{Precisão} & \textbf{Revocação} & \textbf{F1} & \textbf{Acurácia} \\
    \hline
""".replace("%%", "%"))
    for l in linhas_met:
        if l["recorte"].startswith("cat:"):
            continue
        def cel(k: str, l=l) -> str:
            return pct_ic(l[k], l[f"{k}_ic"])
        tex.append(f"    {tex_escape(l['config'])} & {l['recorte']} & {cel('precisao')} & {cel('revocacao')} & "
                   f"{cel('f1')} & {cel('acuracia')} \\\\\n")
    tex.append("    \\hline\n  \\end{tabular}\n\n  \\vspace{2pt}\n"
               "  {\\footnotesize Fonte: Elaborado pela autora (2026).}\n\\end{table}\n\n")

    if testes:
        tex.append(r"""\begin{table}[htbp]
  \centering
  \caption{Resultados dos testes de hipótese (correção de Holm).}
  \label{tab:testes-hipotese}
  \footnotesize
  \begin{tabular}{l l c c c c l}
    \hline
    \textbf{Comparação} & \textbf{Recorte} & \textbf{$b$} & \textbf{$c$} & \textbf{$p$} & \textbf{$p_{Holm}$} & \textbf{$\Delta F1$ [IC 95\%]} \\
    \hline
""")
        for t in testes:
            if t["tipo"] == "McNemar":
                ic = t["delta_ic"]
                dtxt = "--" if t["delta_f1"] is None else (
                    pct(t["delta_f1"]) + (f" [{pct(ic[0])}; {pct(ic[1])}]" if ic else ""))
                tex.append(f"    {tex_escape(t['A'])} $\\times$ {tex_escape(t['B'])} & {t['recorte']} & "
                           f"{t['b_so_A']} & {t['c_so_B']} & {fmt_p(t['p'])} & {fmt_p(t['p_holm'])} & {dtxt} \\\\\n")
            else:
                tex.append(f"    Pares (binomial) & {pares_res['pares']} pares & {pares_res['estrita']} & -- & "
                           f"{fmt_p(t['p'])} & {fmt_p(t['p_holm'])} & -- \\\\\n")
        tex.append("    \\hline\n  \\end{tabular}\n\n  \\vspace{2pt}\n"
                   "  {\\footnotesize Nota: $b$ = decisões em que somente a primeira configuração acerta; "
                   "$c$ = somente a segunda. Fonte: Elaborado pela autora (2026).}\n\\end{table}\n")

    (args.saida / "tabelas.tex").write_text("".join(tex), encoding="utf-8")
    print(f"Arquivos gerados em: {args.saida.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
