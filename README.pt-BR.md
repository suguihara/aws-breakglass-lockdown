# Break-glass e lockdown de contas AWS

[English](README.md)

Uma arquitetura de referência para automatizar a resposta do primeiro dia a um possível evento de segurança na AWS. Um único disparo preserva evidências, abre o caso com a AWS e contém as contas afetadas em três níveis, do diagnóstico ao lockdown total da conta, com aprovação humana antes de qualquer ação que interrompa a operação.

O projeto transforma as orientações do post do AWS Security Blog [What to do when you suspect a security event in your AWS account](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/) (Derek Ramirez e Rovan Omar, 16/dez/2026) em um desenho implementável. Este repositório traz o desenho e os diagramas; ainda não traz código para implantar.

> **Aviso.** Este é um projeto independente da comunidade. Não tem vínculo com a Amazon Web Services nem foi revisado ou endossado por ela. Teste tudo em uma conta não produtiva antes de depender disso, e mantenha o AWS Support ou o AWS Security Incident Response como primeiro contato em um incidente real.

## Conteúdo

- [Princípios de design](#princípios-de-design)
- [Arquitetura de referência](#arquitetura-de-referência)
- [Fluxo de execução por níveis](#fluxo-de-execução-por-níveis)
- [Fluxo de reversão](#fluxo-de-reversão)
- [Pré-requisitos](#pré-requisitos)
- [Identidade de break-glass, aprovações e canal fora de banda](#identidade-de-break-glass-aprovações-e-canal-fora-de-banda)
- [Limitações e passos manuais](#limitações-e-passos-manuais)
- [Diagramas e ferramentas](#diagramas-e-ferramentas)
- [Licença](#licença)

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
| Segurança (delegated admin) | GuardDuty, Security Hub CSPM, EventBridge, Step Functions Lockdown e Unlock, Lambda, DynamoDB, S3 de evidências com Object Lock, aprovação via Amazon Q in chat, CloudTrail Lake ou Athena, Cost Explorer | Detecta, orquestra, aprova, registra estado e guarda evidências |
| Gerenciamento | Organizations (OUs, SCPs, root centralizado) e `OrgQuarantineRole` | Executa o Nível 3: move a conta para a OU Quarantine e aplica SCPs |
| Log Archive | Trail de organização, VPC Flow Logs, AWS Config | Guarda os logs de todas as contas fora do alcance do atacante |
| Workload (Prod e Dev) | `ContainmentRole` e runbooks `AWSSupport-Contain*` do SSM Automation | Recebe a contenção dos Níveis 1 e 2 em EC2, IAM, S3, KMS e rede |
| OU Quarantine | SCP que nega tudo, exceto `BreakGlass-IR` e as roles do Security Incident Response | Isola a conta afetada no Nível 3 |

Os números no desenho seguem a ordem do fluxo: 1 e 2 são os disparos (automático e manual), 3 a aprovação, 4 a execução, 5 o caso com a AWS, 6 a contenção nas contas de workload e 7 a quarentena pela conta de gerenciamento.

## Fluxo de execução por níveis

![Fluxo por níveis](diagrams/pt-BR/png/02-fluxo-niveis.png)

Cada nível só começa depois da aprovação dele. O Nível 1 roda sempre, sem aprovação, porque não interrompe nenhum workload.

| Nível | Objetivo | Aprovação | Ações principais |
| --- | --- | --- | --- |
| 1 | Preservar e diagnosticar | Nenhuma; roda no disparo | Caso no Security Incident Response, checagem de logging, evidências, credential report, Cost Explorer, KMS |
| 2 | Conter alvos específicos | 1 aprovador | Captura de memória, runbooks `AWSSupport-Contain*` com `DryRun=false`, keys desativadas e deny-all, sessões revogadas, network ACL |
| 3 | Lockdown da conta | 2 aprovadores de áreas diferentes | OU Quarantine com SCP deny, SCP de root e remoção das credenciais de root, revogação de todas as sessões |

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
          "arn:aws:iam::*:role/BreakGlass-IR",
          "arn:aws:iam::*:role/AWSSecurityIncidentResponse*"
        ]
      }
    }
  }]
}
```

Confira os nomes exatos das roles que o AWS Security Incident Response cria nas suas contas antes de usar a lista de exceções.

## Fluxo de reversão

![Fluxo de reversão](diagrams/pt-BR/png/03-fluxo-reversao.png)

A reversão também exige duas aprovações e devolve o acesso em cinco etapas, com aprovação entre elas, só depois de confirmadas as pré-condições.

As pré-condições são: causa raiz e porta de entrada conhecidas, backdoors removidos, um período sem atividade das identidades e IPs do atacante, e nenhum finding novo no GuardDuty nem no IAM Access Analyzer. As chaves antigas nunca são reativadas: o retorno usa credenciais novas, e as antigas só são apagadas depois de guardada a evidência.

## Pré-requisitos

Os itens 1 a 11 vêm da lista de itens básicos do post da AWS; os itens 12 a 14 são exigências desta automação.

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
| 12 | Roles de contenção e de execução do SSM via StackSets | A orquestração age em cada conta | Todas as contas membro |
| 13 | AWS Config | Registro da configuração antes de cada mudança | Todas as contas |
| 14 | CloudTrail Lake ou Athena | Consultas rápidas durante o incidente | Conta de segurança |

Para abrir caso pela AWS Support API é preciso plano Business ou superior. A API do AWS Security Incident Response não tem essa exigência.

## Identidade de break-glass, aprovações e canal fora de banda

A identidade de break-glass precisa funcionar justamente quando o SSO e o IdP corporativo estão sob suspeita.

- **Role `BreakGlass-IR` em cada conta:** só pode ser assumida a partir da conta de segurança, com MFA, e fica fora da SCP de quarentena pela condição `aws:PrincipalArn`.
- **Acesso inicial sem IdP:** um usuário IAM de emergência na conta de segurança, com MFA de hardware e credenciais guardadas em cofre físico ou de dupla custódia. É a única exceção à SCP que bloqueia novos usuários IAM.
- **Alarme em todo uso:** uma regra do EventBridge sobre `AssumeRole` da role de break-glass e sobre login do usuário de emergência aciona o plantão na hora.
- **Aprovações:** a Step Functions pausa com `waitForTaskToken` e envia o pedido ao Slack ou Teams pelo Amazon Q Developer in chat applications. O Nível 2 pede um aprovador; o Nível 3 pede dois, de áreas diferentes. Sem resposta no prazo, o fluxo escala para o próximo da lista e nunca avança sozinho.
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

## Diagramas e ferramentas

| Caminho | O que é |
| --- | --- |
| `diagrams/pt-BR/breakglass-lockdown-aws.drawio` | Diagramas editáveis em português (3 páginas), abrir no [draw.io](https://www.drawio.com/) |
| `diagrams/en/breakglass-lockdown-aws.drawio` | Os mesmos diagramas em inglês |
| `diagrams/*/png/` | PNG de cada página |
| `tools/gen_drawio.py` | Gera os `.drawio` a partir de código; os textos em inglês vêm de `tools/i18n_en.json` |
| `tools/build.sh` | Regera os `.drawio` e os PNGs dos dois idiomas com o Chrome headless |

Para editar um diagrama, abra o `.drawio` no draw.io e exporte os PNGs por lá, ou altere `tools/gen_drawio.py` e rode `tools/build.sh`. Rodar o script sobrescreve edições manuais nos `.drawio`.

## Próximos passos

- [ ] Infraestrutura como código: state machines, funções Lambda, roles via StackSets e SCPs
- [ ] Plano de testes para uma organização não produtiva

Contribuições e issues são bem-vindas.

## Licença

A documentação e os diagramas estão sob [CC BY 4.0](LICENSE-docs). O código em `tools/` está sob a [licença MIT](LICENSE). Os ícones de serviços AWS nos diagramas vêm do conjunto AWS Architecture Icons incluído no draw.io e seguem os termos da AWS.
