# AdmissionFence — Kubernetes Admission Coverage & Regression Gate

[![CI](https://github.com/felipewatter/admissionfence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/admissionfence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/admissionfence)](https://github.com/felipewatter/admissionfence/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Python](https://img.shields.io/badge/python-3.11%2B-blue)

**Português (Brasil)** | [English](README.en.md)

> Auditoria offline e determinística da cobertura declarada de validating admission webhooks do Kubernetes. Compare snapshots de configuração contra um contrato independente de cenários críticos antes de aprovar uma mudança.

## 1. Contexto e proposta

O registro de um webhook de admissão não comprova que toda operação desejada esteja sujeita à fiscalização. A configuração precisa combinar regras de API, versão, recurso e subrecurso, escopo, operação e seletores. Também importa a reação a falhas de invocação. AdmissionFence transforma esse conjunto em um relatório auditável por cenário: quais identidades confiáveis têm correspondência certa no modelo, quais são condicionais, excluídas, ausentes ou fail-open. A comparação de snapshots evidencia perda de cobertura sem conectar ao cluster.

Destina-se a DevSecOps, Cloud Security, Platform Engineering, SRE e equipes responsáveis por revisão de mudanças. Complementa, mas não substitui, Gatekeeper, Kyverno, ValidatingAdmissionPolicy, scanners de configuração, RBAC ou testes de integração no API server.

**Estado experimental:** não é um simulador integral do Kubernetes, não certifica segurança, não garante que o webhook aplique a política correta e não realiza chamadas de rede. A análise considera somente cenários finitos e snapshots normalizados fornecidos pelo operador. Identidades de webhook são confiáveis apenas por declaração de política, não por autenticação criptográfica. A cobertura nominal de duas identidades não prova independência de endpoints.

## 2. Funcionalidades

| Controle | Severidade | Interpretação |
|---|---|---|
| AF001 | critical | Quantidade de webhooks confiáveis com cobertura fail-closed inferior ao mínimo |
| AF002 | high | Webhook correspondente com failurePolicy Ignore |
| AF003 | high | Cobertura condicional por CEL não avaliada ou catálogo de equivalência incompleto |
| AF004 | high | Webhook confiável ausente ou excluído pelo modelo |
| AF005 | high | Perda de cobertura nominal fail-closed em comparação ao baseline |

- Regras com operações CREATE, UPDATE, DELETE e CONNECT; API group, versão, recurso, subrecurso e escopo.
- Diferencia `*` (recursos principais) de `*/*` (recursos e subrecursos); suporta `pods/*` e `*/status`.
- `namespaceSelector`, `objectSelector`, matchLabels e operadores In, NotIn, Exists, DoesNotExist; no UPDATE, o objectSelector corresponde quando ao menos um dos objetos presentes corresponde.
- `matchPolicy: Exact` ou `Equivalent`, com catálogo explícito de equivalência no contrato. Não infere equivalências de versões não servidas.
- `failurePolicy: Fail` e `Ignore`; um match não implica aprovação ou rejeição da política de negócio. Uma resposta explícita de rejeição continua rejeitando mesmo se Ignore.
- `matchConditions` CEL não executadas: a presença de qualquer condição torna a correspondência condicional, inclusive expressões aparentemente triviais. Nenhuma expressão é executada.
- Identidades de webhooks autorizadas independentemente do snapshot, mínimo configurável e detecção de perda mesmo acima do mínimo.
- Validação estrita de JSON, limites de recursos, erros sem eco de caminhos e relatórios determinísticos com fingerprints SHA-256 (identidade, não assinatura).
- Saídas terminal, JSON e SARIF 2.1.0 (sem localização fictícia de código); códigos de saída para CI.

## 3. Instalação

Requer Python 3.11 ou superior. Não há dependências externas de runtime. Baixe o wheel e SHA256SUMS da release, verifique a integridade antes de instalar. Exemplo em Linux:

```bash
sha256sum -c SHA256SUMS
python -m venv .venv
source .venv/bin/activate
python -m pip install --no-deps admissionfence-1.0.0-py3-none-any.whl
admissionfence --version
```

Para desenvolvimento, clone e execute na raiz:

```bash
git clone https://github.com/felipewatter/admissionfence.git
cd admissionfence
python -m pip install .
python -m unittest discover -s tests -v
```

No Windows, use `.venv\Scripts\Activate.ps1` para ativar o ambiente. O pacote é publicado no GitHub, não no PyPI.

## 4. Uso e resultados reproduzíveis

```bash
admissionfence audit --policy examples/policy.json --snapshot examples/baseline.json
admissionfence compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --format json
admissionfence audit --policy examples/policy.json --snapshot examples/candidate.json --format sarif > findings.sarif
```

O baseline sintético possui cinco cenários e dois webhooks confiáveis por cenário; retorna zero achados. O candidato sintético retorna 15 achados absolutos. A comparação adiciona dez perdas de cobertura, totalizando 25 achados nas cinco regras. São eventos de evidência, não 25 vulnerabilidades independentes. `--fail-on high` é o padrão; `critical` bloqueia apenas AF001; `none` serve somente para diagnóstico. O nível high exige que toda identidade declarada esteja nominalmente coberta, mesmo quando o mínimo já foi satisfeito. Isso é intencional: o mínimo expressa o limiar crítico, enquanto a perda de uma camada adicional é alerta alto.

| Exit code | Significado |
|---|---|
| 0 | Nenhum achado no limiar selecionado, dentro do modelo |
| 1 | Gate bloqueado por achados |
| 2 | Entrada inválida, incompatível ou análise incompleta; trate como bloqueio |

Compare ignora achados absolutos idênticos ao baseline e inclui AF005 para cada identidade antes fail-closed que perde essa condição. Não ignore o risco existente: execute também `audit`. Os JSONs incluem resultados por caso e, em compare, baseline e todos os achados absolutos do candidato.

## 5. Contratos independentes e entrada normalizada

Um caso é uma requisição representativa na fase de validação, **após mutações**. A política especifica as identidades que deveriam cobri-la. Exemplo simplificado de um caso real do esquema:

```json
{
  "schema_version": 1,
  "cases": [{
    "id": "pod-create", "target": {"group": "", "version": "v1", "resource": "pods"},
    "equivalents": [], "equivalents_complete": true,
    "operation": "CREATE", "scope": "Namespaced",
    "namespace_labels": {"environment": "prod"},
    "old_labels": null, "new_labels": {},
    "trusted_webhooks": ["policy.example.test"], "min_fail_closed": 1
  }]
}
```

Snapshot normalizado:

```json
{
  "schema_version": 1,
  "webhooks": [{
    "name": "policy.example.test",
    "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"], "operations": ["CREATE"], "scope": "Namespaced"}],
    "failurePolicy": "Fail", "matchPolicy": "Exact",
    "namespaceSelector": {"matchLabels": {"environment": "prod"}},
    "objectSelector": {}, "matchConditions": []
  }]
}
```

**Não forneça diretamente YAML/JSON bruto de Kubernetes.** Este formato exige um processo de normalização revisado que projete os campos de matching de todas as configurações `ValidatingWebhookConfiguration` relevantes. A ferramenta não oferece coletor automático nem converte YAML. Não remova condições, regras ou seletores na normalização. A lista `matchConditions` é obrigatória para evitar omissão silenciosa. Os nomes devem ser únicos no inventário normalizado; se houver ambiguidade entre configurações, a entrada deve ser reconciliada por quem administra o cluster antes de usar o gate. Recursos virtuais, controles estáticos e extensões específicas de versões do Kubernetes não fazem parte do modelo suportado. Consulte [esquema](docs/SCHEMA.md).

## 6. Arquitetura e integração

```mermaid
flowchart TD
  P[Contrato revisado: cenarios e identidades] --> V[Validador estrito]
  S[Snapshot normalizado] --> V
  B[Baseline opcional] --> V
  V --> M[Matching de regras e seletores]
  M --> C[Classificacao nominal conservadora]
  C --> R[Regressoes e limiar de cobertura]
  R --> O[JSON / terminal / SARIF]
  O --> G[Exit 0 / 1 / 2]
```

CI: execute audit e compare após normalização confiável. Mantenha política e baseline em local de controle independente do autor do candidato. Não use `continue-on-error`, `|| true` ou threshold `none` em gates reais. Proteja os relatórios, pois identificadores podem revelar topologia e controles. Não envie arquivos reais em issues.

Limites: 4 MiB por entrada, 512 cenários, 256 webhooks, 64 regras por webhook, 64 identidades por caso, 32 aliases, 128 labels por objeto e 2 milhões de unidades de matching por análise. O orçamento controla trabalho de seleção/regras, não constitui limite de tempo ou memória absoluto. Exceder limites produz exit 2. Sem rede, processos externos ou mudanças de configuração durante análise.

## 7. Testes e publicação

```bash
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
# opcional: ferramenta de cobertura para desenvolvimento
coverage run --branch --source=admissionfence -m unittest discover -s tests
coverage report -m
```

Validação local: 74 testes, 1.000 comparações aleatórias de seletores contra um oráculo simples, cobertura combinada de linhas e ramos de 99% arredondada. Veja [relatório](docs/VALIDATION.md). GitHub Actions configurado para Ubuntu, Windows e macOS com Python 3.11, 3.12 e 3.13. Job de release depende de todos os testes e só executa em push da main deste repositório, com verificação de SHA e versão, construção, smoke test isolado e checksums. Ações fixadas por commit. Tags históricas não são sobrescritas. Execução remota depende da publicação do repositório.

## 8. Limitações e modelo de confiança

- Apenas webhooks de validação via API, não mutating webhooks, VAP, políticas estáticas ou implementação/endpoint/TLS do webhook. `Fail` não certifica conteúdo nem disponibilidade. Não protege o próprio registro de webhooks: RBAC e outros mecanismos devem proteger esses recursos.
- Não resolve discovery, conversion, mutações, CEL, usuários, permissões, feature gates, plugins desligados, versões servidas, temporalidade ou autenticidade de snapshots. Catálogo, labels e identidades devem ser completos e confiáveis. Não extrapole uma aprovação a todos os pedidos do cluster.
- O escopo exclui recursos virtuais de autenticação/autorização e peculiaridades de Namespace subresources; use testes de integração reais para estes. `CONNECT` exige contexto de objetos presentes compatível com o pedido real.
- Não há auditoria independente. Não use como única barreira de segurança; valide em ambiente de teste, revise disponibilidade e mantenha procedimentos de recuperação.

## 9. Documentação complementar

- [Arquitetura](docs/ARCHITECTURE.md)
- [Esquema de dados](docs/SCHEMA.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Runbook operacional](docs/OPERATIONS.md)
- [Validação](docs/VALIDATION.md)
- [Segurança](SECURITY.md), [contribuição](CONTRIBUTING.md), [changelog](CHANGELOG.md), [licença](LICENSE).

## 10. Referências oficiais

- [Dynamic Admission Control](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
- [ValidatingWebhookConfiguration v1](https://kubernetes.io/docs/reference/kubernetes-api/admissionregistration/validating-webhook-configuration-v1/)
- [Admission Webhook Good Practices](https://kubernetes.io/docs/concepts/cluster-administration/admission-webhooks-good-practices/)
- [Labels and selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/)
- [Kyverno security guidance](https://kyverno.io/docs/guides/security/)
