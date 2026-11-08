from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import extrair_target_sdk as extrator


def relatorio(sha: str, apk: str, sdk: dict | None) -> dict:
    data = {
        "apk_path": apk,
        "reproducibility": {"apk_sha256": sha},
    }
    if sdk is not None:
        data["sdk"] = sdk
    return data


class ExtrairTargetSdkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        # Caminho com espaço e acentos, como no ambiente da autora.
        self.raiz = Path(self.temp.name) / "Saída SMALIRIS çã"
        self.raiz.mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def escrever(self, pasta: str, conteudo: dict) -> None:
        destino = self.raiz / pasta / "manifest_analysis.json"
        destino.parent.mkdir(parents=True)
        destino.write_text(json.dumps(conteudo, ensure_ascii=False), encoding="utf-8")

    def test_gera_csv_e_avisa_apk_sem_target(self) -> None:
        self.escrever("app b", relatorio("B" * 64, r"C:\Corpus Ação\apps_reais\b app.apk", {"min": 21, "target": 34}))
        self.escrever("a", relatorio("a" * 64, "corpus/droidbench/a.apk", {"min": 8}))
        saida = self.raiz / "target sdk.csv"

        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            codigo = extrator.main(["--smaliris", str(self.raiz), "--saida", str(saida)])

        self.assertEqual(codigo, 0)
        with saida.open(encoding="utf-8-sig", newline="") as arquivo:
            linhas = list(csv.DictReader(arquivo, delimiter=";"))
        self.assertEqual(list(linhas[0]), ["sha256", "arquivo", "min_sdk", "target_sdk"])
        self.assertEqual(
            [(l["sha256"], l["arquivo"], l["min_sdk"], l["target_sdk"]) for l in linhas],
            [
                ("a" * 64, "a.apk", "8", ""),
                ("b" * 64, "b app.apk", "21", "34"),
            ],
        )
        self.assertIn("a.apk: targetSdk não informado", stderr.getvalue())
        self.assertIn("Sem targetSdk: 1", stdout.getvalue())

    def test_ignora_sha_repetido(self) -> None:
        self.escrever("x1", relatorio("c" * 64, "x.apk", {"min": 1, "target": 2}))
        self.escrever("x2", relatorio("c" * 64, "x.apk", {"min": 1, "target": 2}))
        linhas, avisos = extrator.extrair(self.raiz)
        self.assertEqual(len(linhas), 1)
        self.assertTrue(any("repetido" in aviso for aviso in avisos))

    def test_pasta_sem_relatorios_falha(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(extrator.main(["--smaliris", str(self.raiz)]), 1)


if __name__ == "__main__":
    unittest.main()
