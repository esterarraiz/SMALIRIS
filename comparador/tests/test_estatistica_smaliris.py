from __future__ import annotations

import csv
import io
import json
import math
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import estatistica_smaliris as est


def decisoes(acertos_a: list[bool], acertos_b: list[bool]) -> tuple[list[dict], list[dict]]:
    """Gera decisões pareadas com o padrão de acertos informado."""
    dec_a, dec_b = [], []
    for i, (ok_a, ok_b) in enumerate(zip(acertos_a, acertos_b)):
        base = {"sha": f"{i:064x}", "cat": "SQL_INJECTION_RISK", "escopo": "code", "esperado": True}
        dec_a.append({**base, "previsto": ok_a})
        dec_b.append({**base, "previsto": ok_b})
    return dec_a, dec_b


def com_discordantes(b: int, c: int, concordantes: int = 3) -> tuple[list[dict], list[dict]]:
    acertos_a = [True] * b + [False] * c + [True] * concordantes
    acertos_b = [False] * b + [True] * c + [True] * concordantes
    return decisoes(acertos_a, acertos_b)


class McNemarTests(unittest.TestCase):
    def test_valores_conhecidos(self) -> None:
        # p bilateral exato = min(1, 2 * P(X <= min(b, c))), X ~ Bin(b + c, 0,5)
        casos = {
            (1, 6): 16 / 128,          # 2 * (1 + 7) / 2^7 = 0,125
            (0, 5): 2 / 32,            # 2 * 1 / 2^5 = 0,0625
            (2, 10): 2 * 79 / 4096,    # 2 * (1 + 12 + 66) / 2^12 ≈ 0,03857
            (0, 10): 2 / 1024,         # ≈ 0,00195
        }
        for (b, c), esperado in casos.items():
            with self.subTest(b=b, c=c):
                dec_a, dec_b = com_discordantes(b, c)
                resultado = est.mcnemar_exato(dec_a, dec_b)
                self.assertEqual(resultado["b_so_A"], b)
                self.assertEqual(resultado["c_so_B"], c)
                self.assertEqual(resultado["pareadas"], b + c + 3)
                self.assertTrue(math.isclose(resultado["p"], esperado, rel_tol=1e-12))

    def test_simetrico_e_limitado_a_um(self) -> None:
        dec_a, dec_b = com_discordantes(4, 4)
        self.assertEqual(est.mcnemar_exato(dec_a, dec_b)["p"], 1.0)
        dec_a, dec_b = com_discordantes(0, 0)
        self.assertEqual(est.mcnemar_exato(dec_a, dec_b)["p"], 1.0)
        a1, b1 = com_discordantes(1, 6)
        self.assertEqual(est.mcnemar_exato(a1, b1)["p"], est.mcnemar_exato(b1, a1)["p"])

    def test_pareia_por_apk_e_categoria(self) -> None:
        dec_a, dec_b = com_discordantes(2, 0)
        # Decisão sem par em B não entra na contagem.
        dec_a.append({"sha": "f" * 64, "cat": "COMMAND_EXECUTION", "escopo": "code",
                      "esperado": True, "previsto": True})
        resultado = est.mcnemar_exato(dec_a, dec_b)
        self.assertEqual(resultado["pareadas"], 5)
        self.assertEqual(resultado["b_so_A"], 2)


class HolmTests(unittest.TestCase):
    def test_valores_conhecidos(self) -> None:
        # Ordenados: 0,005*4=0,02; 0,01*3=0,03; 0,03*2=0,06; 0,04*1=0,04 -> max acumulado 0,06
        ajustados = est.holm([0.01, 0.04, 0.03, 0.005])
        for obtido, esperado in zip(ajustados, [0.03, 0.06, 0.06, 0.02]):
            self.assertTrue(math.isclose(obtido, esperado, rel_tol=1e-12))

    def test_limita_a_um_e_um_unico_teste(self) -> None:
        self.assertEqual(est.holm([0.6, 0.9]), [1.0, 1.0])
        self.assertEqual(est.holm([0.2]), [0.2])

    def test_binomial_unilateral(self) -> None:
        # P(X >= 3) com X ~ Bin(3; 0,25) = 0,25^3
        self.assertTrue(math.isclose(est.binomial_maior(3, 3, 0.25), 0.25 ** 3))
        self.assertEqual(est.binomial_maior(0, 5, 0.25), 1.0)


SHA_A = "a" * 64
SHA_B = "b" * 64


def gabarito_exemplo() -> dict:
    return {
        "apps": [
            {"sha256": SHA_A, "categories": {
                "SQL_INJECTION_RISK": {"expected": True},
                "APP_DEBUGGABLE": {"expected": False},
                "EXPORTED_ACTIVITY": {"expected": True},
            }},
            {"sha256": SHA_B.upper(), "categories": {
                "SQL_INJECTION_RISK": {"expected": True},
                "APP_DEBUGGABLE": {"expected": "true"},
                "EXPORTED_ACTIVITY": {"expected": False},
                "COMMAND_EXECUTION": {"expected": None},
            }},
        ]
    }


def linha(sha: str, cat: str, escopo: str, sm, mb, comparavel: bool = True) -> dict:
    return {
        "sha256": sha, "categoria_id": cat, "escopo": escopo, "comparavel": comparavel,
        "smaliris_suporta": True, "mobsf_suporta": True,
        "smaliris_valor": sm, "mobsf_valor": mb,
    }


def relatorio_exemplo() -> dict:
    return {
        "comparisons": [
            # SMALIRIS: VP, FP, VP (component_set), FN, VP, VN
            linha(SHA_A, "SQL_INJECTION_RISK", "code", True, False),
            linha(SHA_A, "APP_DEBUGGABLE", "manifest", True, False),
            linha(SHA_A, "EXPORTED_ACTIVITY", "manifest", {"names": ["x"], "count": 1}, {"names": [], "count": 0}),
            linha(SHA_B, "SQL_INJECTION_RISK", "code", False, True),
            linha(SHA_B, "APP_DEBUGGABLE", "manifest", True, True),
            linha(SHA_B, "EXPORTED_ACTIVITY", "manifest", {"names": [], "count": 0}, {"names": [], "count": 0}),
            # Ignoradas: rótulo pendente no gabarito e categoria não comparável.
            linha(SHA_B, "COMMAND_EXECUTION", "code", True, True),
            linha(SHA_A, "TRACKERS", "mobsf-exclusive", None, True, comparavel=False),
        ]
    }


class MetricasTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        # Caminho com espaço e acentos.
        self.raiz = Path(self.temp.name) / "Resultados Avaliação"
        self.raiz.mkdir()
        self.gabarito = self.raiz / "ground truth.json"
        self.gabarito.write_text(json.dumps(gabarito_exemplo()), encoding="utf-8")
        self.relatorio = self.raiz / "comparação" / "comparison_report.json"
        self.relatorio.parent.mkdir()
        self.relatorio.write_text(json.dumps(relatorio_exemplo()), encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_gabarito_normaliza_sha_e_ignora_pendente(self) -> None:
        gab = est.carregar_gabarito(self.gabarito)
        self.assertEqual(len(gab), 6)
        self.assertTrue(gab[(SHA_B, "APP_DEBUGGABLE")])
        self.assertNotIn((SHA_B, "COMMAND_EXECUTION"), gab)

    def test_metricas_smaliris(self) -> None:
        gab = est.carregar_gabarito(self.gabarito)
        nome, decs = est.carregar_config(f"C1={self.relatorio}:SMALIRIS", gab)
        self.assertEqual(nome, "C1")
        self.assertEqual(len(decs), 6)
        c = est.contar(decs)
        self.assertEqual(c, {"vp": 3, "fp": 1, "fn": 1, "vn": 1})
        m = est.metricas(c)
        self.assertAlmostEqual(m["precisao"], 0.75)
        self.assertAlmostEqual(m["revocacao"], 0.75)
        self.assertAlmostEqual(m["f1"], 0.75)
        self.assertAlmostEqual(m["acuracia"], 4 / 6)

        codigo = est.contar(est.filtrar(decs, "code"))
        self.assertEqual(codigo, {"vp": 1, "fp": 0, "fn": 1, "vn": 0})
        manifesto = est.metricas(est.contar(est.filtrar(decs, "manifest")))
        self.assertAlmostEqual(manifesto["precisao"], 2 / 3)
        self.assertAlmostEqual(manifesto["revocacao"], 1.0)
        self.assertAlmostEqual(manifesto["f1"], 0.8)

    def test_metricas_mobsf_e_casos_indefinidos(self) -> None:
        gab = est.carregar_gabarito(self.gabarito)
        _, decs = est.carregar_config(f"C3={self.relatorio}:MobSF", gab)
        self.assertEqual(est.contar(decs), {"vp": 2, "fp": 0, "fn": 2, "vn": 2})
        # Sem positivos previstos: precisão e F1 indefinidos.
        m = est.metricas({"vp": 0, "fp": 0, "fn": 2, "vn": 3})
        self.assertIsNone(m["precisao"])
        self.assertEqual(m["revocacao"], 0.0)
        self.assertIsNone(m["f1"])
        self.assertAlmostEqual(m["acuracia"], 0.6)

    def test_execucao_completa_gera_arquivos(self) -> None:
        sdk = self.raiz / "target sdk.csv"
        sdk.write_text(
            "﻿sha256;arquivo;min_sdk;target_sdk\n"
            f"{SHA_A};a ç.apk;21;26\n{SHA_B};b.apk;23;34\n",
            encoding="utf-8",
        )
        saida = self.raiz / "saída estatística"
        with redirect_stdout(io.StringIO()):
            codigo = est.main([
                "--gabarito", str(self.gabarito),
                "--config", f"C1={self.relatorio}:SMALIRIS",
                "--config", f"C3={self.relatorio}:MobSF",
                "--comparar", "C1,C3",
                "--comparar", "C1,C3:codigo",
                "--sdk", str(sdk),
                "--bootstrap", "200",
                "--saida", str(saida),
            ])
        self.assertEqual(codigo, 0)
        for nome in ("metricas.csv", "testes.csv", "estratificacao_sdk.csv", "tabelas.tex"):
            self.assertTrue((saida / nome).is_file(), nome)
        with (saida / "metricas.csv").open(encoding="utf-8-sig", newline="") as arquivo:
            linhas = {(l["config"], l["recorte"]): l for l in csv.DictReader(arquivo, delimiter=";")}
        self.assertEqual(linhas[("C1", "geral")]["vp"], "3")
        self.assertAlmostEqual(float(linhas[("C1", "geral")]["f1"]), 0.75)
        with (saida / "testes.csv").open(encoding="utf-8-sig", newline="") as arquivo:
            testes = list(csv.DictReader(arquivo, delimiter=";"))
        self.assertEqual(len(testes), 2)
        # Geral: C1 acerta 4 (A-SQL, A-EXP, B-DEB, B-EXP); C3 acerta 4 (A-DEB, B-SQL, B-DEB, B-EXP)
        self.assertEqual((testes[0]["b"], testes[0]["c"]), ("2", "2"))
        self.assertEqual(float(testes[0]["p"]), 1.0)


if __name__ == "__main__":
    unittest.main()
