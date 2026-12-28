# Break-glass e lockdown de contas AWS

[![CI](https://github.com/suguihara/aws-breakglass-lockdown/actions/workflows/ci.yml/badge.svg)](https://github.com/suguihara/aws-breakglass-lockdown/actions/workflows/ci.yml)

**Idioma:** [English](README.md) (versão de referência) · Português (Brasil) · [Español](README.es.md)

A versão de referência deste repositório é a em inglês. Este arquivo é uma tradução; se houver diferença, vale o texto em inglês.

Uma arquitetura de referência para automatizar a resposta do primeiro dia a um possível evento de segurança na AWS. Um único disparo preserva evidências, abre o caso com a AWS e contém as contas afetadas em três níveis, do diagnóstico ao lockdown total da conta, com aprovação humana antes de qualquer ação que interrompa a operação.

O projeto transforma as orientações do post do AWS Security Blog [What to do when you suspect a security event in your AWS account](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/) (Derek Ramirez e Rovan Omar, 16/dez/2026) em um desenho implementável. Este repositório traz o desenho, os diagramas e uma [implementação em Terraform](terraform/README.pt-BR.md) com o código das Lambdas e testes.

> **Aviso.** Este é um projeto independente da comunidade. Não tem vínculo com a Amazon Web Services nem foi revisado ou endossado por ela. Teste tudo em uma conta não produtiva antes de depender disso, e mantenha o AWS Support ou o AWS Security Incident Response como primeiro contato em um incidente real.

## Conteúdo

- [Primeiros passos](#primeiros-passos)
- [Princípios de design](#princípios-de-design)
- [Arquitetura de referência](#arquitetura-de-referência)
- [Fluxo de execução por níveis](#fluxo-de-execução-por-níveis)
- [Fluxo de reversão](#fluxo-de-reversão)
- [Identidade de break-glass, aprovações e canal fora de banda](#identidade-de-break-glass-aprovações-e-canal-fora-de-banda)
- [Limitações e passos manuais](#limitações-e-passos-manuais)
- [Implementação](#implementação)
- [Custo em standby](#custo-em-standby)
- [Diagramas e ferramentas](#diagramas-e-ferramentas)
- [Próximos passos](#próximos-passos)
- [Licença](#licença)

## Primeiros passos

### O que é preciso

Os itens 1 a 11 vêm da lista de itens básicos do post da AWS; os itens 12 a 15 completam este desenho.

| # | Serviço ou configuração | Para quê | Onde fica |
| --- | --- | --- | --- |
| 1 | AWS Organizations com todos os recursos | OU de quarentena, SCPs, delegated admin | Gerenciamento |
| 2 | Trail de organização no CloudTrail, multi-região | Evidência e buscas de StopLogging, AssumeRole, GetSecretValue | Grava no Log Archive |
| 3 | S3 data events nos buckets sensíveis | Saber que dado foi lido; vem desligado por padrão | Trail de organização |
| 4 | VPC Flow Logs em todas as VPCs | Rastrear o tráfego do atacante | Grava no Log Archive |
| 5 | GuardDuty em todas as contas e regiões, com planos opt-in | Detecção e gatilho do Nível 1 | Admin na conta de segurança |
| 6 | Security Hub CSPM em todas as contas e regiões | Findings agregados e exposure findings | Admin na conta de segurança |
| 7 | AWS Security Incident Response, 2+ contatos e roles de contenção | Caso com a AWS e contenção pela própria AWS | Conta de segurança |
| 8 | Gestão centralizada de root | Remover credenciais de root das contas membro | Gerenciamento |
| 9 | AWS Budgets e Cost Anomaly Detection | Gasto inesperado (EC2, Bedrock) | Todas as contas |
| 10 | AWS Backup com Vault Lock e testes de restore | Ponto de recuperação limpo | Contas com dados críticos |
| 11 | Log de invocação do Bedrock | Prompts e respostas em caso de abuso; vem desligado | Contas que usam Bedrock |
| 12 | Roles de contenção e de break-glass via StackSet | A orquestração age em cada conta | Todas as contas membro |
| 13 | AWS Config | Registro da configuração antes de cada mudança | Todas as contas |
| 14 | CloudTrail Lake ou Athena | Consultas rápidas durante o incidente | Conta de segurança |
| 15 | Terraform 1.6+ | Implanta a automação; o Python 3 roda os testes e a ferramenta de aprovação | Quem faz o deploy |

Para abrir caso pela AWS Support API é preciso plano Business ou superior. A API do AWS Security Incident Response não tem essa exigência.

Nem tudo precisa estar pronto no primeiro dia:

- **Para rodar os testes:** só Python e Terraform, sem conta AWS.
- **Para implantar e ter o disparo automático:** itens 1, 2, 5 e 15, mais o trusted access de StackSets e um principal de emergência fora do IdP corporativo. O Terraform cria as roles do item 12. A lista completa está em [Antes de implantar](terraform/README.pt-BR.md#antes-de-implantar).
- **Recursos opcionais:** com o item 7, o Nível 1 abre o caso sozinho; o item 8 só é necessário para apagar credenciais de root no Nível 3.
- **Para investigar e recuperar:** os demais itens. A automação não os chama, mas sem eles você pode não descobrir o que foi lido e por quem, nem ter uma cópia limpa para restaurar.

### Até onde a solução vai

| Área | Cobre | Não cobre |
| --- | --- | --- |
| Detecção | Findings do GuardDuty iniciam o Nível 1; um responder pode iniciar qualquer nível à mão | Findings do Security Hub, alertas de orçamento e SIEM como gatilho |
| Evidência | Snapshots de EBS, policies do IAM, credential report e uma exportação limitada do event history do CloudTrail | Captura de memória, a menos que você forneça o documento SSM; análise completa dos logs |
| Contenção | Access keys, usuários, sessões de roles, instâncias EC2, subnets, buckets S3 e a conta inteira | Parar instâncias EC2 ou funções Lambda que já estão rodando; a conta de gerenciamento |
| Aprovação | Uma pessoa no Nível 2 e duas no Nível 3, com escalonamento | Impedir que quem pediu aprove o próprio pedido; isso depende do seu processo |
| Reversão | OU original, rede, S3 Block Public Access e as policies de deny-all | Chaves desativadas, sessões revogadas e credenciais de root apagadas |
| Caso com a AWS | AWS Security Incident Response | Casos no AWS Support, abertos à mão |
| Fora da AWS | Nada | Okta ou Microsoft Entra ID, senha do root, rotação de segredos, causa raiz e comunicação |

**Status da validação:** os testes automatizados simulam a AWS. Antes de depender disso em um incidente, seu time precisa confirmar em uma organização não produtiva:

- [ ] Um finding de exemplo do GuardDuty, de severidade alta e gerado em uma conta membro de teste, inicia o Nível 1, e as evidências chegam ao bucket.
- [ ] O Nível 2 espera uma aprovação e isola uma instância e um usuário descartáveis.
- [ ] O Nível 3 espera duas pessoas diferentes e move uma conta de teste para a OU de quarentena, e a `BreakGlass-IR` continua funcionando nela.
- [ ] O Unlock devolve a OU, a rede e as policies do IAM, uma etapa aprovada por vez.
- [ ] O uso da role de break-glass aciona o plantão, inclusive a partir de uma região extra.

Veja também [Limitações e passos manuais](#limitações-e-passos-manuais) e os [limites da implementação em Terraform](terraform/README.pt-BR.md#limites).

### Por onde começar

1. Rode os testes, sem conta AWS: [Testes](terraform/README.pt-BR.md#testes).
2. Responda às quatro decisões em [Identidade de break-glass, aprovações e canal fora de banda](#identidade-de-break-glass-aprovações-e-canal-fora-de-banda) e escolha operadores e aprovadores.
3. Implante em uma organização não produtiva: [Deploy](terraform/README.pt-BR.md#implantar).
4. Percorra a lista acima e depois faça um game day com quem estaria de plantão.

## Princípios de design

Toda ação automática precisa poder ser desfeita, e nada é alterado antes de a evidência estar guardada.

- **Reversível primeiro:** desativar em vez de apagar, negar em vez de remover, isolar em vez de encerrar.
- **Evidência antes da mudança:** snapshots, logs, policies e configuração de cada recurso são capturados antes da contenção.
- **Aprovação proporcional ao impacto:** o Nível 1 roda sozinho, o Nível 2 exige uma aprovação e o Nível 3 exige duas.
- **Estado registrado:** cada ação grava o valor original, e uma state machine de reversão usa esse registro.
- **Independência do ambiente afetado:** a orquestração fica na conta de segurança, a identidade de break-glass não depende do IdP corporativo e a comunicação usa um canal separado.
- **Testado antes de precisar:** runbooks validados em conta não produtiva, tabletop e game day periódicos.

## Arquitetura de referência

![Arquitetura de referência](diagrams/pt-BR/png/01-arquitetura.png)

A orquestração fica na conta de segurança e age nas demais contas por roles criadas antes do incidente; nada depende das contas afetadas para funcionar.

| Conta | Componentes | Papel no break-glass |
| --- | --- | --- |
| Segurança (delegated admin) | GuardDuty, Security Hub CSPM, EventBridge, Step Functions Lockdown e Unlock, Lambda, DynamoDB, S3 de evidências com Object Lock, notificações SNS e API de aprovação assinada com IAM, CloudTrail Lake ou Athena, Cost Explorer | Detecta, orquestra, aprova, registra estado e guarda evidências |
| Gerenciamento | Organizations (OUs, SCPs, root centralizado) e `OrgQuarantineRole` | Executa o Nível 3: move a conta para a OU Quarantine e aplica SCPs |
| Log Archive | Trail de organização, VPC Flow Logs, AWS Config | Guarda os logs de todas as contas fora do alcance do atacante |
| Workload (Prod e Dev) | `BreakGlassContainmentRole` e `BreakGlass-IR`, criadas por StackSet | Recebe a contenção dos Níveis 1 e 2 em EC2, IAM, S3, KMS e rede |
| OU Quarantine | SCP que nega tudo, exceto `BreakGlass-IR`, a role de contenção e as roles do Security Incident Response que você incluir pelo nome exato | Isola a conta afetada no Nível 3 |

Os números no desenho seguem a ordem do fluxo: 1 e 2 são os disparos (automático e manual), 3 a aprovação, 4 a execução, 5 o caso com a AWS, 6 a contenção nas contas de workload e 7 a quarentena pela conta de gerenciamento.

## Fluxo de execução por níveis

![Fluxo por níveis](diagrams/pt-BR/png/02-fluxo-niveis.png)

Cada nível só começa depois da aprovação dele. O Nível 1 roda sempre, sem aprovação, porque não interrompe nenhum workload.

| Nível | Objetivo | Aprovação | Ações principais |
| --- | --- | --- | --- |
| 1 | Preservar e diagnosticar | Nenhuma; roda no disparo | Caso no Security Incident Response, checagem de logging, evidências, credential report, Cost Explorer, KMS |
| 2 | Conter alvos específicos | 1 aprovador | Captura de memória, keys desativadas e deny-all, sessões revogadas, instâncias isoladas por security group, network ACL, S3 Block Public Access |
| 3 | Lockdown da conta | 2 aprovadores de áreas diferentes | Revogação das sessões de todas as roles, remoção opcional das credenciais de root, OU Quarantine com SCP deny |

Um finding de alta severidade só inicia o Nível 1. Um responder usando a role de break-glass pode pedir o nível desejado. Os passos manuais (senha do root, IdP, segredos e comunicação) correm em paralelo desde o início.

Exemplo de SCP de quarentena:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "QuarantineDenyAll",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*",
    "Condition": {
      "ArnNotLike": {
        "aws:PrincipalArn": [
          "arn:aws:iam::*:role/breakglass/BreakGlass-IR",
          "arn:aws:iam::*:role/breakglass/BreakGlassContainmentRole"
        ]
      },
      "Null": { "aws:AssumedRoot": "true" }
    }
  }]
}
```

A condição `Null` mantém funcionando as sessões de root abertas pelo acesso root centralizado (`sts:AssumeRoot`), para ainda ser possível remover as credenciais de root de uma conta em quarentena. As roles isentas ficam num caminho IAM próprio, e uma segunda SCP impede qualquer um, exceto o StackSet, de alterá-las; assim o atacante não consegue editar a relação de confiança delas nem criar uma role parecida que passe pela exceção. Para deixar passar também as roles do AWS Security Incident Response, inclua os nomes exatos delas nas suas contas, não um curinga.

## Fluxo de reversão

![Fluxo de reversão](diagrams/pt-BR/png/03-fluxo-reversao.png)

A reversão também exige duas aprovações e devolve o acesso em cinco etapas, com aprovação entre elas, só depois de confirmadas as pré-condições.

A implementação em Terraform automatiza as etapas de OU, rede e IAM, cada uma com sua aprovação; reconstruir, emitir credenciais novas e apagar as chaves antigas ficam com o seu time.

As pré-condições são: causa raiz e porta de entrada conhecidas, backdoors removidos, um período sem atividade das identidades e IPs do atacante, e nenhum finding novo no GuardDuty nem no IAM Access Analyzer. As chaves antigas nunca são reativadas: o retorno usa credenciais novas, e as antigas só são apagadas depois de guardada a evidência.

## Identidade de break-glass, aprovações e canal fora de banda

A identidade de break-glass precisa funcionar justamente quando o SSO e o IdP corporativo estão sob suspeita.

- **Role `BreakGlass-IR` em cada conta:** só pode ser assumida a partir da conta de segurança, com MFA, e fica fora da SCP de quarentena pela condição `aws:PrincipalArn`.
- **Acesso inicial sem IdP:** um usuário IAM de emergência na conta de segurança, com MFA de hardware e credenciais guardadas em cofre físico ou de dupla custódia. É a única exceção à SCP que bloqueia novos usuários IAM.
- **Alarme em todo uso:** uma regra do EventBridge sobre `AssumeRole` da role de break-glass aciona o plantão na hora. `AssumeRole` é um evento somente leitura do CloudTrail, então a regra precisa receber eventos de gerenciamento somente leitura. Crie também um alarme de login do usuário de emergência.
- **Aprovações:** a Step Functions pausa com `waitForTaskToken` e publica o pedido no SNS (e-mail, ou Slack e Teams pelo Amazon Q Developer in chat applications). Os aprovadores respondem com uma requisição assinada com IAM, e cada identidade conta uma vez. O Nível 2 pede um aprovador; o Nível 3 pede dois, de preferência de áreas diferentes. Sem resposta no prazo, o pedido escala e nunca avança sozinho.
- **Canal fora de banda:** sala de crise e chat que não dependem do e-mail nem do SSO corporativo, definidos antes do incidente.

Decisões a fechar antes do primeiro uso, como recomenda o post da AWS:

- [ ] Quem aprova isolar um sistema de produção às 2h da manhã?
- [ ] A prioridade é preservar evidência ou parar o atacante mais rápido?
- [ ] Como os segredos serão rotacionados nas aplicações?
- [ ] Quem comunica liderança, clientes e reguladores, e em quanto tempo?

## Limitações e passos manuais

O lockdown reduz o dano, mas não substitui a investigação nem as decisões de negócio.

- **SCP de quarentena:** não vale para a conta de gerenciamento nem para service-linked roles, e não para EC2 e Lambda que já estão rodando. Por isso o Nível 2 isola a rede com network ACL.
- **Credenciais já emitidas:** credenciais temporárias duram até 36 horas, e API keys de curta duração do Bedrock não podem ser revogadas uma a uma. Revogar sessões da role também derruba os usuários legítimos.
- **Security group:** mudar a regra não corta conexões já rastreadas; a network ACL corta, mas afeta a subnet inteira e não bloqueia tráfego dentro dela.
- **Snapshot de EBS:** não guarda a memória. A captura de memória precisa vir antes de parar ou isolar a instância.
- **Senha do root:** não há API para trocá-la; é passo manual.
- **IdP externo:** desativar o usuário e resetar credenciais no Okta ou Entra ID é feito lá, ou por integração separada com a API deles.
- **Rotação de segredos, causa raiz e comunicação:** ficam com o time, mesmo com as roles de contenção do AWS Security Incident Response implantadas.
- **Fim do incidente:** só após um período sem atividade das identidades e IPs do atacante, sem novos findings, e com as detecções mantidas ligadas.

## Implementação

A pasta [`terraform/`](terraform/README.pt-BR.md) implanta este desenho: um módulo de segurança (state machines, Lambda, API de aprovação, estado, evidências e alarmes), um módulo de gerenciamento (OU Quarantine, SCP, role de quarentena e as roles das contas membro via StackSet) e um encaminhador por região. O código das Lambdas fica em [`lambda/`](lambda/breakglass), os testes em [`tests/`](tests) e os pedidos de exemplo em [`examples/requests/`](examples/requests). A contenção chama as APIs da AWS diretamente e registra cada valor original, para a state machine de Unlock conseguir restaurá-lo.

O código passa nos testes unitários, mas os autores ainda não o executaram numa organização real. Revise e teste primeiro numa organização não produtiva.

## Custo em standby

Implantada e parada, à espera de um incidente, a automação custa US$ 1,40 por mês numa conta: só a chave KMS e quatro alarmes do CloudWatch têm preço fixo. Com a rotação anual ligada, a chave soma US$ 1,00 no segundo ano e mais US$ 1,00 no terceiro, até o teto de US$ 3,40. Valores em USD, região us-east-1, sem impostos, consultados na Price List API da AWS em 23/12/2026.

| Serviço | O que fica implantado | Preço unitário (us-east-1) | Standby (US$/mês) |
| --- | --- | --- | --- |
| [AWS KMS](https://aws.amazon.com/kms/pricing/) | 1 chave gerenciada pelo cliente, com rotação automática | US$ 1,00 por chave/mês; +US$ 1,00 na 1ª e na 2ª rotação; US$ 0,03 por 10 mil requisições (20 mil grátis/mês) | 1,00 no ano 1 · 2,00 no ano 2 · 3,00 do ano 3 em diante |
| [Amazon DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/) | 1 tabela on-demand com PITR | US$ 0,625 por milhão de gravações; US$ 0,125 por milhão de leituras; US$ 0,25/GB-mês acima de 25 GB; PITR US$ 0,20/GB-mês | 0,00 (poucos KB) |
| [Amazon S3](https://aws.amazon.com/s3/pricing/) | 1 bucket de evidências com versionamento e Object Lock | US$ 0,023/GB-mês; US$ 0,005 por mil PUT | 0,00 (vazio) |
| [AWS Lambda](https://aws.amazon.com/lambda/pricing/) | 2 funções | US$ 0,20 por milhão de requisições; US$ 0,0000166667 por GB-segundo | 0,00 |
| [AWS Step Functions](https://aws.amazon.com/step-functions/pricing/) | 2 máquinas de estado Standard (Lockdown e Unlock) | US$ 0,025 por mil transições de estado | 0,00 |
| [Amazon API Gateway](https://aws.amazon.com/api-gateway/pricing/) | 1 HTTP API de aprovação | US$ 1,00 por milhão de requisições | 0,00 |
| [Amazon SNS](https://aws.amazon.com/sns/pricing/) | 2 tópicos com assinatura de e-mail | 1.000 e-mails/mês grátis, depois US$ 2,00 por 100 mil | 0,00 |
| [Amazon EventBridge](https://aws.amazon.com/eventbridge/pricing/) | 3 regras no barramento padrão da região principal (gatilho do GuardDuty, uso do break-glass, execuções com falha), mais 2 em cada região extra | eventos de serviços AWS ingeridos: grátis; entrega a outra conta: US$ 1,00 por milhão | 0,00 (só cobra quando um evento casa) |
| [Amazon CloudWatch Logs](https://aws.amazon.com/cloudwatch/pricing/) | 5 grupos de log (2 Lambdas, 2 máquinas de estados, API) | US$ 0,50/GB ingerido; US$ 0,03/GB-mês armazenado | 0,00 |
| [Alarmes do Amazon CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) | 4 alarmes que avisam quando a própria automação falha | US$ 0,10 por métrica de alarme/mês | 0,40 |
| [Amazon SQS](https://aws.amazon.com/sqs/pricing/) | 1 fila dead-letter para os alvos do EventBridge, mais 1 em cada região extra | 1 milhão de requisições/mês grátis, depois US$ 0,40 por milhão | 0,00 (vazia) |
| AWS Organizations, SCPs, StackSets e IAM | OU de quarentena, 2 SCPs, StackSet das roles nas contas membro, roles e políticas | sem cobrança | 0,00 |
| **Total em standby** |  |  | **1,40 no ano 1 · 3,40 no teto** |

Um incidente real custa centavos nesses mesmos serviços: execuções, invocações e gravações são cobradas por uso. O que cresce é o volume de evidências guardadas no S3.

Os pré-requisitos ficam fora do total, porque o preço depende do volume de cada conta e a maioria já costuma estar ligada:

| Pré-requisito | Preço unitário (us-east-1) | Observação |
| --- | --- | --- |
| [Amazon GuardDuty](https://aws.amazon.com/guardduty/pricing/) | US$ 4,00 por milhão de eventos do CloudTrail analisados; US$ 1,00/GB de VPC Flow Logs e DNS nos primeiros 500 GB | 30 dias grátis por conta; planos opt-in cobram à parte |
| [AWS CloudTrail](https://aws.amazon.com/cloudtrail/pricing/) | primeira cópia dos eventos de gerenciamento grátis; cópias extras US$ 2,00 por 100 mil; eventos de dados US$ 0,10 por 100 mil | a trilha de organização costuma ser a primeira cópia |
| VPC Flow Logs | US$ 0,25/GB entregue no S3 nos primeiros 10 TB | mais o armazenamento na conta Log Archive |
| [AWS Security Hub CSPM](https://aws.amazon.com/security-hub/pricing/) | US$ 0,001 por verificação nas primeiras 100 mil por conta e região | 30 dias grátis |
| [AWS Config](https://aws.amazon.com/config/pricing/) | US$ 0,003 por item de configuração; US$ 0,001 por avaliação de regra nas primeiras 100 mil | cresce com a quantidade de recursos alterados |
| [AWS Security Incident Response](https://aws.amazon.com/security-incident-response/pricing/) | primeiros 10 mil achados/mês grátis; depois US$ 0,000676 por achado | incluso no Enterprise Support e no Unified Operations |

Fontes dos preços: [Price List API da AWS](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json) (arquivos us-east-1 publicados entre 10 e 17/12/2026) e a página de preço linkada em cada serviço. Para outras regiões, use o [AWS Pricing Calculator](https://calculator.aws/).

## Diagramas e ferramentas

| Caminho | O que é |
| --- | --- |
| `diagrams/pt-BR/breakglass-lockdown-aws.drawio` | Diagramas editáveis em português (3 páginas), abrir no [draw.io](https://www.drawio.com/) |
| `diagrams/en/breakglass-lockdown-aws.drawio` | Os mesmos diagramas em inglês |
| `diagrams/es/breakglass-lockdown-aws.drawio` | Os mesmos diagramas em espanhol |
| `diagrams/*/png/` | PNG de cada página |
| `tools/gen_drawio.py` | Gera os `.drawio` a partir de código; os textos são escritos em português e traduzidos por `tools/i18n_en.json` e `tools/i18n_es.json` |
| `tools/build.sh` | Regera os `.drawio` e os PNGs dos três idiomas com o Chrome headless |

Para editar um diagrama, abra o `.drawio` no draw.io e exporte os PNGs por lá, ou altere `tools/gen_drawio.py` e rode `tools/build.sh`. Rodar o script sobrescreve edições manuais nos `.drawio`.

## Próximos passos

- [x] Infraestrutura como código: state machines, funções Lambda, roles via StackSets e SCPs
- [ ] Plano de testes e execução numa organização não produtiva
- [ ] Exemplo de documento de captura de memória
- [ ] Integração com IdPs externos (Okta, Microsoft Entra ID)

Contribuições e issues são bem-vindas.

## Licença

A documentação e os diagramas estão sob [CC BY 4.0](LICENSE-docs). O código em `lambda/`, `terraform/`, `tests/` e `tools/` está sob a [licença MIT](LICENSE). Os ícones de serviços AWS nos diagramas vêm do conjunto AWS Architecture Icons incluído no draw.io e seguem os termos da AWS.
