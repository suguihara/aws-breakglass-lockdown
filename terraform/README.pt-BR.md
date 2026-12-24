# Implementação em Terraform

**Idioma:** [English](README.md) (versão de referência) · Português (Brasil) · [Español](README.es.md)

A versão de referência é a em inglês. Este arquivo é uma tradução; se houver diferença, vale o texto em inglês.

Esta pasta implanta a automação de break-glass e lockdown descrita no [README principal](../README.pt-BR.md). Leia os [limites](#limites) antes de implantar e teste primeiro numa organização que não seja de produção.

> **Status:** os testes unitários (Python com moto, Terraform com providers simulados) passam, mas os autores ainda não executaram o código numa organização AWS real. Use como ponto de partida para revisar e testar, não como produto pronto.

## Conteúdo

- [O que é implantado](#o-que-é-implantado)
- [Antes de implantar](#antes-de-implantar)
- [Implantar](#implantar)
- [Executar](#executar)
- [Aprovações](#aprovações)
- [Reversão (Unlock)](#reversão-unlock)
- [O que cada nível muda](#o-que-cada-nível-muda)
- [Limites](#limites)
- [Testes](#testes)

## O que é implantado

| Módulo | Conta | Recursos |
| --- | --- | --- |
| [`modules/security`](modules/security) | Segurança (resposta a incidentes) | State machines Lockdown e Unlock, Lambdas de ações e de aprovação, API de aprovação com autenticação IAM, tabela DynamoDB de estado, bucket S3 de evidências com Object Lock, chave KMS, tópicos SNS, gatilho do GuardDuty, role de entrada do break-glass com alarme de uso, policies de operador e aprovador, alarmes de automonitoramento e fila dead-letter do EventBridge |
| [`modules/management`](modules/management) | Gerenciamento | OU Quarantine e SCP, uma SCP que protege as roles de break-glass em toda a organização, `BreakGlassOrgQuarantineRole`, StackSet gerenciado pelo serviço que cria `BreakGlassContainmentRole` e `BreakGlass-IR` no caminho `/breakglass/` das contas membro |
| [`modules/alarm_region`](modules/alarm_region) | Segurança, uma vez por região extra | Encaminha findings do GuardDuty e o uso da role de break-glass para a região principal, com retries e fila dead-letter (alarme opcional via `alarm_topic_arn`) |
| [`examples/complete`](examples/complete) | As duas | Os três módulos ligados |

O código das Lambdas fica em [`../lambda/breakglass`](../lambda/breakglass) e o Terraform empacota. A contenção chama as APIs da AWS diretamente, sem os runbooks `AWSSupport-Contain*`, para que todo valor original fique registrado num só lugar e o Unlock consiga restaurá-lo.

## Antes de implantar

Precisa estar pronto antes:

1. **AWS Organizations com todas as funcionalidades**, e credenciais do Terraform para a conta de gerenciamento e para a conta de segurança.
2. **GuardDuty** com a conta de segurança como administradora delegada, em todas as regiões usadas. Sem isso, só pedidos manuais disparam a automação.
3. **Uma trilha do CloudTrail na conta de segurança que registre eventos de gerenciamento somente leitura** (ReadWriteType `All`). `AssumeRole` é um evento somente leitura; sem isso o alarme de uso do break-glass nunca dispara. Uma trilha da organização resolve.
4. **Acesso confiável do CloudFormation StackSets** no Organizations, para o StackSet gerenciado pelo serviço criar as roles nas contas membro.
5. **AWS Security Incident Response** (opcional). Com `case_provider = "security-ir"`, o Nível 1 abre um caso na conta de segurança. Sem assinatura, use `case_provider = "none"` e abra o caso no AWS Support à mão.
6. **Acesso root centralizado** (só se ligar `delete_root_credentials`): acesso confiável do IAM no Organizations, e então `manage_centralized_root_access = true` ou habilitar em outro lugar.
7. **Um principal de emergência** em `breakglass_trusted_principal_arns`: por exemplo um usuário IAM na conta de segurança com MFA físico, fora do IdP corporativo.

Defina quem são os operadores (iniciam execuções) e os aprovadores (respondem às aprovações). Aprovadores precisam ser usuários do IAM Identity Center ou usuários IAM: a API recusa outras roles, porque nelas quem chama escolhe o nome da sessão.

Por padrão, o módulo de gerenciamento anexa à raiz da organização uma SCP de proteção (`protect_breakglass_roles`). Ela nega a todos, exceto às roles de execução do StackSet (`stacksets-exec-*`), qualquer mudança nas roles do caminho `/breakglass/`. Confira se isso não conflita com a forma como vocês gerenciam o IAM, ou aponte `protect_target_ids` para OUs específicas.

## Implantar

```bash
cd terraform/examples/complete
cp terraform.tfvars.example terraform.tfvars   # ajuste contas, principals e e-mails
terraform init
terraform apply -target=module.security        # as roles das contas membro confiam em roles criadas aqui
terraform apply
```

Depois do apply:

- Confirme as assinaturas de e-mail do SNS (cada endereço recebe um e-mail de confirmação).
- Inscreva o plantão no tópico de escalonamento. Além de timeouts e do uso da role de break-glass, ele recebe os alertas de automonitoramento: execuções de Lockdown ou Unlock que falham, estouram o tempo ou são abortadas, erros nas duas Lambdas ou na API de aprovação, e qualquer gatilho ou alerta que o EventBridge não conseguiu entregar, que fica na fila dead-letter (`events_dlq_url`).
- Anexe `operator_policy_arn` e `approver_policy_arn` às pessoas certas, por exemplo com permission sets do IAM Identity Center na conta de segurança.
- Confira se as instâncias do StackSet terminaram em todas as contas (console do CloudFormation, StackSets).
- Rode um Nível 1 numa conta de teste, depois um Nível 2 numa instância e num usuário descartáveis, depois um Unlock.

Variáveis que mais mudam o comportamento:

| Variável | Padrão | Efeito |
| --- | --- | --- |
| `auto_max_tier` | `1` | Maior nível que um finding do GuardDuty pode pedir. Acima de 1 continua esperando aprovação. |
| `auto_trigger_min_severity` | `7` | Severidade do GuardDuty que dispara o Nível 1 |
| `approval_timeout_seconds` / `max_escalations` | `1800` / `3` | Quanto cada aprovação espera e quantas vezes escala antes de parar |
| `protected_account_ids` | `[]` | Contas que nunca são contidas; gerenciamento e segurança sempre são protegidas |
| `exempt_role_patterns` / `scp_exempt_role_patterns` | `[]` | Roles extras que o Nível 3 não toca e que a SCP de quarentena deixa passar. Use nomes exatos, como as roles do AWS Security Incident Response nas suas contas, e inclua-as em `protected_role_arn_patterns`. |
| `event_retry_max_age_seconds` / `event_retry_attempts` | `3600` / `10` | Por quanto tempo e quantas vezes o EventBridge tenta de novo um gatilho ou alerta antes de mandá-lo para a fila dead-letter |
| `protect_breakglass_roles` | `true` | SCP na organização que impede qualquer um, exceto o StackSet, de alterar as roles de break-glass |
| `delete_root_credentials` | `false` | O Nível 3 apaga as credenciais de root das contas membro. O Unlock não desfaz. Ajuste nos dois módulos. |
| `memory_capture_document` | `""` | Documento SSM executado nas instâncias antes do isolamento; vazio significa capturar memória à mão |
| `evidence_object_lock_mode` | `GOVERNANCE` | `COMPLIANCE` impede apagar evidência até o fim da retenção, inclusive para o root |

## Executar

Um finding do GuardDuty igual ou acima do limite de severidade dispara o Nível 1 sozinho. Para disparar à mão, use a policy de operador e um dos [pedidos de exemplo](../examples/requests):

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw lockdown_state_machine_arn)" \
  --input file://../../../examples/requests/tier2-contain.json
```

O pedido informa contas, regiões, nível e alvos:

| Campo | Significado |
| --- | --- |
| `accounts` | IDs das contas (12 dígitos) no escopo |
| `regions` | Regiões que o Nível 1 verifica; padrão `default_regions` |
| `requested_tier` | 1, 2 ou 3 |
| `start_time` | Primeiro sinal do evento; padrão 24 horas atrás |
| `targets` | `access_keys`, `users`, `roles`, `instances`, `subnets`, `buckets`, cada item com seu `account` |
| `incident_id` | Continua um incidente existente (por exemplo, subir para o Nível 3) e pula o Nível 1 |

O resumo de cada nível vai para o tópico de notificação e, quando existe caso, para o caso do Security Incident Response. As evidências vão para `s3://<bucket de evidências>/<id do incidente>/`.

## Aprovações

Cada aprovação publica um pedido no tópico de notificação com os comandos para responder. Os aprovadores respondem com as próprias credenciais da AWS:

```bash
python3 tools/approve.py --api "$(terraform output -raw approval_api_url)" \
  --incident inc-20261223-101500-a1b2 --gate tier2 --decision approve
```

| Aprovação (gate) | Quantas | Depois |
| --- | --- | --- |
| `tier2` | 1 | Contenção do Nível 2 |
| `tier3` | 2, de identidades diferentes | Lockdown do Nível 3 |
| `unlock` | 2, de identidades diferentes | Início do Unlock |
| `unlock-organization`, `unlock-network`, `unlock-iam` | 1 cada | Restauração daquela etapa |

A API só aceita requisições assinadas com SigV4, e só de usuários IAM e sessões do IAM Identity Center. Ela conta pessoas, não ARNs: o nome do usuário IAM e o nome da sessão do Identity Center (o nome do usuário, que quem chama não escolhe) são comparados sem diferenciar maiúsculas, então a mesma pessoa com dois permission sets, ou com um usuário IAM de mesmo nome, conta uma vez.

As aprovações pertencem à execução que as pediu: aprovações dadas a uma execução interrompida nunca valem para uma nova. Uma rejeição encerra a execução, inclusive quando chega enquanto a aprovação estava escalando. Sem resposta no prazo, a aprovação escala para o tópico de escalonamento e pede de novo, até `max_escalations` vezes, e então para; nunca avança sozinha. Rode uma execução por incidente de cada vez.

A própria Lambda confere a aprovação antes do Nível 2, do Nível 3 e de cada etapa do Unlock, então invocá-la fora da Step Functions não pula aprovação. Quem pede a execução não fica impedido de aprová-la; garanta isso por processo.

## Reversão (Unlock)

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw unlock_state_machine_arn)" \
  --input '{"incident_id": "inc-20261223-101500-a1b2"}'
```

O Unlock precisa de duas aprovações para começar e de uma por etapa, nesta ordem: **organization** (conta volta à OU original), **network** (security groups, network ACLs, S3 Block Public Access), **iam** (as policies `BreakGlassDenyAll` são apagadas; nada guardado na tabela é escrito de volta no IAM). Cada etapa restaura cada alvo uma vez, a partir do valor registrado antes da primeira mudança do incidente, e uma etapa repetida trata recursos que já não existem como restaurados.

A automação nunca desfaz, e o resumo final lista: access keys desativadas, sessões revogadas (as policies `AWSRevokeOlderSessions` ficam até você removê-las), chaves KMS reativadas no Nível 1 e credenciais de root apagadas. Emita credenciais novas em vez de reativar as antigas.

## O que cada nível muda

| Nível | Mudança | Registrado para o Unlock |
| --- | --- | --- |
| 1 | Caso, verificação de logs, evidências e snapshots, credential report, custo por região e serviço, chaves KMS com exclusão agendada são recuperadas | Mudanças no KMS só são relatadas |
| 2 | Access keys desativadas; policy inline `BreakGlassDenyAll` nos usuários; `AWSRevokeOlderSessions` nas roles; instâncias num security group sem regras; subnets numa network ACL vazia; S3 Block Public Access nos buckets | Security groups, associações de network ACL, Block Public Access e policies deny-all são restaurados; chaves e sessões são relatadas |
| 3 | Conta movida primeiro para a OU Quarantine; depois, sessões revogadas em todas as roles, exceto service-linked, reservadas da AWS, as de break-glass no seu caminho e as isentas; remoção opcional das credenciais de root | A OU é restaurada; sessões e credenciais de root são relatadas |

## Limites

- **Workloads rodando:** a SCP de quarentena não para instâncias nem funções que já estão rodando, e não vale na conta de gerenciamento nem para service-linked roles. Use o isolamento de rede do Nível 2 nas instâncias.
- **Security groups e conexões rastreadas:** trocar o security group não corta conexões já rastreadas; a network ACL corta, mas afeta a subnet inteira.
- **Memória:** o isolamento pode cortar o caminho do agente SSM. Capture a memória antes de aprovar o Nível 2, ou configure `memory_capture_document`.
- **Contas grandes:** cada execução da Lambda tem 15 minutos. O Nível 3 trata uma conta por execução (até 5 em paralelo) e põe a conta em quarentena antes de revogar as sessões, então um timeout ainda a deixa isolada; uma conta com milhares de roles pode exigir dividir mais a revogação.
- **Repetições e incidentes sobrepostos:** subir um incidente de nível roda o Nível 2 de novo (e pede a aprovação dele de novo); alvos que o incidente já conteve são pulados. Instâncias e subnets já isoladas por outro incidente também são puladas, e continuam contidas até esse outro incidente ser revertido.
- **A conta de segurança é a raiz de confiança:** quem nela puder invocar a Lambda de ações, gravar na tabela de estado ou chamar `states:SendTaskSuccess` consegue enfraquecer os controles. Restrinja essas permissões às roles da própria automação.
- **Tamanho das evidências:** a exportação do histórico do CloudTrail para em `event_history_max` eventos por conta e região. Use CloudTrail Lake ou Athena para o histórico completo.
- **Regiões:** findings do GuardDuty e uso da role de break-glass fora da região principal só chegam por `alarm_region`. O encaminhamento de eventos somente leitura entre regiões não foi testado.
- **Nomes na exceção da SCP:** confira os nomes das roles que o AWS Security Incident Response cria nas suas contas e ajuste `scp_exempt_role_patterns` e `exempt_role_patterns`.
- **IdP externo, senha do root e rotação de segredos** continuam manuais.

## Testes

```bash
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/ruff check .                       # lint (regras em ruff.toml)
.venv/bin/pytest tests                       # código das Lambdas contra o moto
terraform fmt -check -recursive terraform
cd terraform/modules/security && terraform init -backend=false && terraform test
cd ../management && terraform init -backend=false && terraform test
```

Os testes do Terraform usam providers simulados e não precisam de credenciais da AWS. Eles verificam a ligação entre recursos e os padrões, não o comportamento da AWS.

O [workflow de CI](../.github/workflows/ci.yml) roda tudo isso a cada push e pull request, com Python 3.12 (o runtime das Lambdas): lint, testes unitários, `terraform fmt`, `validate` em todos os módulos e no exemplo, e `terraform test`. Ele também regenera os três arquivos `.drawio` e falha se forem diferentes dos que estão no repositório. Não precisa de credenciais da AWS e pede só leitura do repositório; as actions ficam fixadas num commit e o Dependabot propõe atualizações uma vez por mês.
