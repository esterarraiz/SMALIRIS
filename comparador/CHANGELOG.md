# Alterações

## 1.2.0 (catálogo 1.3.0)

- Nova opção `--regra-codigo {fluxo_confirmado,alcance_estatico}` (padrão
  `fluxo_confirmado`, idêntico à 1.1.0). Com `alcance_estatico`, a SMALIRIS é
  positiva em SQL, WebView e execução de comandos quando um candidato
  `RISK-CODE-001` (componente exportado alcança a operação pelo grafo de
  chamadas) contribui para o candidato consolidado e a operação da categoria
  está entre as evidências `sensitive_operation` (marcador
  `STATIC-REACH-SINK`). Coocorrência isolada (`RISK-FLOW-001` sem fluxo) e
  contexto de deep link (`RISK-URI-001`) não contam. Serve para a ablação da
  SMALIRIS executada com `--sem-fluxo-dados`.
- Catálogo 1.3.0: campo `smaliris_patterns_alcance_estatico` nas três
  categorias de código. Os padrões da regra padrão não mudaram.
- O `summary` do `comparison_report.json` registra `regra_codigo_smaliris`,
  `regra_codigo_descricao` e `smaliris_fluxo_dados` (configuração lida dos
  relatórios). Há aviso quando relatórios sem fluxo são comparados com a regra
  `fluxo_confirmado`.
- A regra do MobSF não muda.
- `run_comparison.ps1` aceita `-RegraCodigo`.
- Novos scripts: `extrair_target_sdk.py` (gera `target_sdk.csv`),
  `verificar_equivalencia.py` (compara as classificações de duas execuções) e
  `estatistica_smaliris.py` (McNemar exato, Holm, bootstrap), com testes.

## 1.1.0 (catálogo 1.2.0)

- Categorias de código (SQL, WebView e execução de comandos): para a SMALIRIS,
  somente candidatos com fluxo de dados confirmado (`correlation_basis =
  confirmed-data-flow`) classificam a categoria, pelo destino sensível
  confirmado (marcador `CONFIRMED-SINK`). Candidatos de coocorrência, alcance
  estático ou contexto de URI deixam de contar.
- Tráfego em texto claro: o comparador deixa de inferir o padrão por
  `targetSdk` para a SMALIRIS. Cada ferramenta é avaliada apenas pelo que
  informa, já que o relatório do MobSF não traz o `targetSdk`.
- Testes atualizados e novos testes para as duas regras.

## 1.0.1

- Corrigida a leitura de `debuggable` em campos diretos e achados do Manifest.
- Adotado o padrão do Android para `usesCleartextTraffic` quando o atributo não
  estiver declarado: permitido até `targetSdk` 27 e bloqueado a partir do 28.
- Corrigida a leitura de `appsec.security_score` do MobSF.
- Separada a exportação efetiva da exportação explicitamente declarada.
- Normalizados descritores, nomes relativos e nomes totalmente qualificados de
  componentes Android.
- Componentes exportados agora são comparados pelos nomes; contagem é fallback.
- Achados SQL, WebView e execução de comandos são comparados por presença, sem
  tratar granularidades diferentes de evidência como divergência automática.
- Adicionados `revisao_manual.csv` e `ground_truth_template.json`.
- O gabarito passou a ignorar valores pendentes em vez de convertê-los em falso.
- Adicionadas métricas agregadas na categoria `TOTAL`.
- Ampliados os testes de regressão para normalização, componentes, score e
  gabarito.
