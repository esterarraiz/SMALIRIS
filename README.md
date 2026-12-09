# SMALIRIS

**Static Manifest Analysis and Low-level Instruction Risk Inspection System**

Ferramenta de análise estática de aplicações Android desenvolvida como Trabalho
de Conclusão de Curso:

> **SMALIRIS: Análise Estática do Manifesto e Inspeção de Risco em Instruções de
> Baixo Nível de Aplicações Android**

| | |
|---|---|
| **Autora** | Ester Arraiz de Matos |
| **Orientador** | Prof. Me. Thiago Magalhães de Brito Rodrigues |
| **Instituição** | Universidade Federal do Tocantins (UFT) – Câmpus Universitário de Palmas |
| **Curso** | Bacharelado em Ciência da Computação |
| **Local e ano** | Palmas (TO), 2026 |

## Sobre

A SMALIRIS recebe um arquivo APK e procura configurações potencialmente
inseguras e caminhos de risco relacionados à exposição de componentes e à
comunicação entre aplicações. Para isso, ela:

1. descompila o APK com o Apktool;
2. analisa o `AndroidManifest.xml`: componentes exportados, intent-filters, deep
   links, `debuggable`, tráfego em texto claro e permissões;
3. localiza o código Smali dos componentes exportados e monta um grafo de
   chamadas limitado (profundidade padrão 7);
4. identifica, por um catálogo de APIs, fontes de entrada, validações e
   operações sensíveis (SQL, WebView, execução de comandos, IPC etc.);
5. rastreia o fluxo de dados entre registradores, da fonte até a operação
   sensível;
6. correlaciona essas evidências em candidatos de risco e gera relatórios em
   JSON (com schema versionado) e em HTML.

Os resultados são **candidatos** para revisão. Eles apoiam a análise de
segurança, mas não comprovam que uma vulnerabilidade seja explorável.

## Resultados do experimento

Corpus de 30 APKs (10 aplicações reais de código aberto, 10 aplicações
intencionalmente vulneráveis e 10 do DroidBench) e 10 categorias de segurança,
totalizando 300 decisões avaliadas contra um gabarito de referência
(`comparador/ground_truth.json`).

| Configuração | Precisão | Revocação | F1 | Acurácia |
|---|---|---|---|---|
| C1 – SMALIRIS (completa) | 100,00% | 84,80% | 91,77% | 93,67% |
| C2 – SMALIRIS sem fluxo de dados (ablação) | 95,54% | 85,60% | 90,30% | 92,33% |
| C3 – MobSF | 91,59% | 78,40% | 84,48% | 88,00% |

- **C1 × C3:** a diferença é estatisticamente significativa pelo teste de
  McNemar exato (p < 0,001; p de Holm = 0,002).
- **C1 × C2, só nas categorias de código:** o rastreamento de fluxo eliminou 5
  falsos positivos, mas a diferença não foi significativa (p = 0,219).

Os relatórios da comparação estão em `comparacao_completa/` e
`comparacao_sem_fluxo/`. As divergências também constam em
`comparacao_categorias.csv`. O comparador gera as planilhas auxiliares e o
modelo de gabarito ao reproduzir o experimento. As métricas e os testes
estatísticos estão em `resultados_estatistica/`.

## Estrutura do repositório

```text
main.py                     CLI da SMALIRIS
tcc_analyzer/               Pacote principal (manifesto, Smali, grafo, fluxo, correlação, relatórios)
  catalog/                  Catálogo de APIs
  schemas/                  Schema JSON do relatório (versão 2.1)
tests/                      Testes da ferramenta
run_corpus.ps1              Executa a SMALIRIS em todo o corpus
run_mobsf_corpus.ps1        Executa o MobSF em todo o corpus
comparador/                 Comparador SMALIRIS × MobSF, gabarito, estatística e testes
comparacao_completa/        Comparação C1 (SMALIRIS completa) e C3 (MobSF)
comparacao_sem_fluxo/       Comparação C2 (ablação sem fluxo de dados)
resultados_estatistica/     Métricas com IC 95%, testes de hipótese e tabelas LaTeX
execucoes_corpus*.csv       Registro das execuções (SHA-256, tempo, status)
target_sdk.csv              minSdk e targetSdk de cada APK
```

Os APKs, as saídas brutas (`output/`) e os relatórios brutos do MobSF não
ficam no repositório. Os APKs são identificados pelo SHA-256 na tabela abaixo.

## Requisitos

- Python 3.10 ou superior (não há dependências externas);
- [Apktool](https://apktool.org/) disponível no `PATH` (ou informado com `--apktool`);
- Windows PowerShell, para os scripts `.ps1`.

## Uso

Para analisar um APK:

```powershell
python main.py caminho\para\app.apk
```

| Opção | Efeito |
|---|---|
| `--max-call-depth N` | profundidade do grafo de chamadas (padrão: 7) |
| `--output PASTA` | pasta de saída (padrão: `output`) |
| `--apktool CAMINHO` | executável do Apktool |
| `--sem-fluxo-dados` | ablação: não executa a análise de fluxo de dados |
| `--json` | também mostra o relatório JSON no terminal |

A saída fica em `output/<nome-do-apk>/`, com `manifest_analysis.json` e
`analysis_report.html`.

## Reproduzindo o experimento

Os comandos abaixo devem ser executados na raiz do projeto, com os APKs em
`Corpus/` e os relatórios do MobSF em `resultados_mobsf/`.

```powershell
# 1. SMALIRIS completa e sem fluxo de dados
.\run_corpus.ps1
.\run_corpus.ps1 -SemFluxoDados

# 2. Comparação com o gabarito
.\comparador\run_comparison.ps1 -PastaSmaliris .\output -PastaMobSF .\resultados_mobsf `
    -PastaSaida .\comparacao_completa -Gabarito .\comparador\ground_truth.json
.\comparador\run_comparison.ps1 -PastaSmaliris .\output_sem_fluxo -PastaMobSF .\resultados_mobsf `
    -PastaSaida .\comparacao_sem_fluxo -Gabarito .\comparador\ground_truth.json `
    -RegraCodigo alcance_estatico

# 3. targetSdk e estatística
python comparador/extrair_target_sdk.py --smaliris output --saida target_sdk.csv
python comparador/estatistica_smaliris.py --gabarito comparador/ground_truth.json `
    --config C1=comparacao_completa/comparison_report.json:SMALIRIS `
    --config C2=comparacao_sem_fluxo/comparison_report.json:SMALIRIS `
    --config C3=comparacao_completa/comparison_report.json:MobSF `
    --comparar C1,C3 --comparar C1,C2:codigo --sdk target_sdk.csv `
    --saida resultados_estatistica
```

Para rodar os testes:

```powershell
python -m pytest -q tests
cd comparador; python -m pytest -q tests
```

Mais detalhes sobre o comparador estão em [`comparador/README.md`](comparador/README.md).

## Corpus

| Grupo | Arquivo | SHA-256 |
|---|---|---|
| apps_reais | ch.blinkenlights.android.vanilla_13200.apk | `0150f08387032ed3d5a5952dbe13646bff2878f01c2c9267e6dc32ecb8747003` |
| apps_reais | com.beemdevelopment.aegis_82.apk | `0eecec45de0da3ff1358004b51e2960d9178551643a6ed44f6496ea9ec999c19` |
| apps_reais | com.darkempire78.opencalculator_53.apk | `2642613868a8a80f0ce963a4863bc153e7281b97b3bbdf36ca92a99dded7134a` |
| apps_reais | com.nononsenseapps.feeder_4113.apk | `0aa5eb094f94ca29ab7956d75b9e5d7c19785ebdac74b9ae512930084338bf3c` |
| apps_reais | de.baumann.browser_159.apk | `3cb274f869f777c8b420fd55a822eca72e11e22906161b07accd19b5c8be7b36` |
| apps_reais | de.danoeh.antennapod_3120295.apk | `3f43a4337a693cdb49141afe06cb596e88c796009ed77bff51e9444ce2d1ebfc` |
| apps_reais | me.zhanghai.android.files_40.apk | `2fe900bf43d725b655008d438f5ca46d0da0f301e3784403b5b96c3fc2df6e8a` |
| apps_reais | net.gsantner.markor_163.apk | `3f9f260dc3e32a1281cb8803eea6f926eef897579f68a5d35f922523974b84b9` |
| apps_reais | org.fdroid.basic_2000050.apk | `3d8d150d66a7b49788143104a7280c74a8ae0428e815e1234a38aa318c6b45a6` |
| apps_reais | org.moire.opensudoku_20260920.apk | `89a783890d8d26caaed18cae017fc348a18ac87c72cca16719597b02eac8cf7c` |
| apps_vulneraveis | allsafe.apk | `d6792d6634a033f048f935f1269179d3c27b859c4c34b1e9e5b008a88375efd9` |
| apps_vulneraveis | AndroGoat.apk | `3e6f6b538b82874dd94c0d8cdadd69ba54d49b59d2c7eb055073892e8a4fc0e0` |
| apps_vulneraveis | DVACv1.apk | `fbd9ab802d418cc3fbfd89b3cea1c9c4d3cbe20f5f19db79979cbc73ad845516` |
| apps_vulneraveis | dvba_v1.1.0.apk | `76c308fac6a655a3534771777780e004feb1d91be032857768c891b2baf40ba6` |
| apps_vulneraveis | InjuredAndroid-1.0.12-release.apk | `b6b8d2dbd7a428b7754e6e537ba5790c35a73253533454e0768dbf1520a7ed15` |
| apps_vulneraveis | InsecureBankv2.apk | `21d91e09112a0195ef52958bdad2b94d0c93c2c8b4d63abff2d64ec7d9590e71` |
| apps_vulneraveis | InsecureShop.apk | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| apps_vulneraveis | MSTG-Android-Java.apk | `fce864e59f05eb64e3d668783b757d66d4fe5022c8811a32af0b33e7d2f3cde5` |
| apps_vulneraveis | MSTG-Android-Kotlin.apk | `86c059775aa09e4794defd40f81e69751a81019b1b1f285b30b8f7c5bb5e8b68` |
| apps_vulneraveis | sieve.apk | `31878e33c526f9747c9b7ff38954bfcb2acc2a947ce7103589438e034637a6b7` |
| droidbench | ActivityCommunication2.apk | `2b226f745d8174271c1e8c7d93ea29fc66f311b787286990ea8a7f1ceaf1bdc0` |
| droidbench | ActivityCommunication5.apk | `315b5a9bec75394d9350dd8f05a26750b3363e50bf8c16b0bcbc0f752d39155c` |
| droidbench | ArrayAccess1.apk | `6e2c6bacad33aa2254a0728bdc540a15025a732f4255450c4e333b34626deafc` |
| droidbench | ArrayAccess3.apk | `70ba8c61b07bb376f37a6555b1615f2a5a370f8eae9ac01cae14340773b9bfc9` |
| droidbench | BroadcastTaintAndLeak1.apk | `3c31c21ff15a3b1eec0c19f4f5676589002f3af2c3023821a98f84b3ceb8852e` |
| droidbench | ComponentNotInManifest1.apk | `30707cf3cf5d61d33071413a18921ca6459358413111dffa8949daf80ac5ac77` |
| droidbench | FieldSensitivity1.apk | `6439cb5617499ffc493fbbafe85826f9f89dddbcfbc28dd538b9d227bec4aacc` |
| droidbench | FieldSensitivity3.apk | `ab066ca777d1e9246a733680e94195850710401a1f5c0f6d1a5b78c31f7b3564` |
| droidbench | ServiceCommunication1.apk | `2a0b5f0f854aa81e533e825cf63ebc4bc37e3b0e55d9df2db3e914f0aecb5cf9` |
| droidbench | Unregister1.apk | `58acc608ead125dd3285b4f172db50f497040a171397e296c34f161bd1fec4e7` |
