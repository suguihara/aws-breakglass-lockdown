# Break-glass y lockdown de cuentas de AWS

[![CI](https://github.com/suguihara/aws-breakglass-lockdown/actions/workflows/ci.yml/badge.svg)](https://github.com/suguihara/aws-breakglass-lockdown/actions/workflows/ci.yml)

**Idioma:** [English](README.md) (versión de referencia) · [Português (Brasil)](README.pt-BR.md) · Español

La versión de referencia de este repositorio es la versión en inglés. Este archivo es una traducción; si hay diferencias, prevalece el texto en inglés.

Una arquitectura de referencia para automatizar la respuesta del primer día ante un posible evento de seguridad en AWS. Un solo disparo preserva la evidencia, abre un caso con AWS y contiene las cuentas afectadas en tres niveles, desde el diagnóstico hasta el lockdown total de la cuenta, con aprobación humana antes de cualquier acción que interrumpa la operación.

El proyecto convierte las recomendaciones del post del AWS Security Blog [What to do when you suspect a security event in your AWS account](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/) (Derek Ramirez y Rovan Omar, 16 de diciembre de 2026) en un diseño que se puede construir. Este repositorio contiene el diseño, los diagramas y una [implementación en Terraform](terraform/README.es.md) con el código de las Lambdas y sus pruebas.

> **Aviso.** Este es un proyecto independiente de la comunidad. No está afiliado a Amazon Web Services ni ha sido revisado o respaldado por ella. Pruebe todo en una cuenta que no sea de producción antes de depender de esto, y mantenga a AWS Support o AWS Security Incident Response como primer contacto durante un incidente real.

## Contenido

- [Primeros pasos](#primeros-pasos)
- [Principios de diseño](#principios-de-diseño)
- [Arquitectura de referencia](#arquitectura-de-referencia)
- [Flujo de ejecución por niveles](#flujo-de-ejecución-por-niveles)
- [Flujo de reversión](#flujo-de-reversión)
- [Identidad de break-glass, aprobaciones y canal fuera de banda](#identidad-de-break-glass-aprobaciones-y-canal-fuera-de-banda)
- [Límites y pasos manuales](#límites-y-pasos-manuales)
- [Implementación](#implementación)
- [Costo en standby](#costo-en-standby)
- [Diagramas y herramientas](#diagramas-y-herramientas)
- [Próximos pasos](#próximos-pasos)
- [Licencia](#licencia)

## Primeros pasos

### Qué se necesita

Los ítems 1 a 11 provienen de la lista básica del post de AWS; los ítems 12 a 15 completan este diseño.

| # | Servicio o configuración | Para qué | Dónde |
| --- | --- | --- | --- |
| 1 | AWS Organizations con todas las funciones | OU de cuarentena, SCPs, delegated admin | Administración |
| 2 | Trail de organización de CloudTrail, multirregión | Evidencia y búsquedas de StopLogging, AssumeRole, GetSecretValue | Escribe en Log Archive |
| 3 | S3 data events en los buckets sensibles | Saber qué datos se leyeron; viene desactivado por defecto | Trail de organización |
| 4 | VPC Flow Logs en todas las VPCs | Rastrear el tráfico del atacante | Escribe en Log Archive |
| 5 | GuardDuty en todas las cuentas y regiones, con planes de protección opt-in | Detección y disparo del Nivel 1 | Admin en la cuenta de seguridad |
| 6 | Security Hub CSPM en todas las cuentas y regiones | Findings agregados y exposure findings | Admin en la cuenta de seguridad |
| 7 | AWS Security Incident Response, 2+ contactos y roles de contención | Caso con AWS y contención por los responders de AWS | Cuenta de seguridad |
| 8 | Acceso root centralizado | Eliminar las credenciales de root de las cuentas miembro | Administración |
| 9 | AWS Budgets y Cost Anomaly Detection | Gasto inesperado (EC2, Bedrock) | Todas las cuentas |
| 10 | AWS Backup con Vault Lock y pruebas de restauración | Un punto de recuperación limpio | Cuentas con datos críticos |
| 11 | Registro de invocación de modelos de Amazon Bedrock | Prompts y respuestas si se abusa del acceso; viene desactivado | Cuentas que usan Bedrock |
| 12 | Roles de contención y de break-glass mediante un StackSet | Permite que la orquestación actúe en cada cuenta | Todas las cuentas miembro |
| 13 | AWS Config | Registra la configuración antes de cada cambio | Todas las cuentas |
| 14 | CloudTrail Lake o Athena | Consultas rápidas durante el incidente | Cuenta de seguridad |
| 15 | Terraform 1.6+ | Despliega la automatización; Python 3 ejecuta las pruebas y la herramienta de aprobación | Quien hace el despliegue |

Abrir un caso mediante la AWS Support API requiere un plan Business o superior. La API de AWS Security Incident Response no tiene ese requisito.

No todo tiene que estar listo el primer día:

- **Para ejecutar las pruebas:** solo Python y Terraform, sin cuenta de AWS.
- **Para desplegar y tener el disparo automático:** ítems 1, 2, 5 y 15, más el trusted access de StackSets y un principal de emergencia fuera del IdP corporativo. Terraform crea los roles del ítem 12. La lista completa está en [Antes de desplegar](terraform/README.es.md#antes-de-desplegar).
- **Funciones opcionales:** con el ítem 7, el Nivel 1 abre el caso solo; el ítem 8 solo hace falta para borrar credenciales de root en el Nivel 3.
- **Para investigar y recuperar:** los demás ítems. La automatización no los llama, pero sin ellos quizá no descubra qué se leyó y quién lo hizo, ni tenga una copia limpia para restaurar.

### Hasta dónde llega la solución

| Área | Cubre | No cubre |
| --- | --- | --- |
| Detección | Los findings de GuardDuty inician el Nivel 1; un responder puede iniciar cualquier nivel a mano | Findings de Security Hub, alertas de presupuesto y SIEM como disparo |
| Evidencia | Snapshots de EBS, políticas de IAM, credential report y una exportación limitada del event history de CloudTrail | Captura de memoria, salvo que usted proporcione el documento de SSM; análisis completo de los logs |
| Contención | Access keys, usuarios, sesiones de roles, instancias EC2, subnets, buckets de S3 y la cuenta completa | Detener instancias EC2 o funciones Lambda que ya están en ejecución; la cuenta de administración |
| Aprobación | Una persona en el Nivel 2 y dos en el Nivel 3, con escalamiento | Impedir que quien hizo la solicitud la apruebe; eso depende de su proceso |
| Reversión | OU original, red, S3 Block Public Access y las políticas deny-all | Claves desactivadas, sesiones revocadas y credenciales de root borradas |
| Caso con AWS | AWS Security Incident Response | Casos de AWS Support, abiertos a mano |
| Fuera de AWS | Nada | Okta o Microsoft Entra ID, contraseña de root, rotación de secretos, causa raíz y comunicación |

**Estado de la validación:** las pruebas automatizadas simulan AWS. Antes de depender de esto en un incidente, su equipo debe confirmar en una organización que no sea de producción:

- [ ] Un finding de ejemplo de GuardDuty, de severidad alta y generado en una cuenta miembro de prueba, inicia el Nivel 1, y la evidencia llega al bucket.
- [ ] El Nivel 2 espera una aprobación y aísla una instancia y un usuario desechables.
- [ ] El Nivel 3 espera a dos personas distintas y mueve una cuenta de prueba a la OU de cuarentena, y `BreakGlass-IR` sigue funcionando en ella.
- [ ] Unlock restaura la OU, la red y las políticas de IAM, una etapa aprobada a la vez.
- [ ] El uso del rol de break-glass avisa al equipo de guardia, también desde una región adicional.

Vea también [Límites y pasos manuales](#límites-y-pasos-manuales) y los [límites de la implementación en Terraform](terraform/README.es.md#límites).

### Por dónde empezar

1. Ejecute las pruebas, sin cuenta de AWS: [Pruebas](terraform/README.es.md#pruebas).
2. Responda las cuatro decisiones de [Identidad de break-glass, aprobaciones y canal fuera de banda](#identidad-de-break-glass-aprobaciones-y-canal-fuera-de-banda) y elija operadores y aprobadores.
3. Despliegue en una organización que no sea de producción: [Despliegue](terraform/README.es.md#desplegar).
4. Recorra la lista anterior y luego haga un game day con quienes estarían de guardia.

## Principios de diseño

Toda acción automática debe poder revertirse, y nada cambia antes de que la evidencia esté guardada.

- **Reversible primero:** desactivar en lugar de borrar, denegar en lugar de eliminar, aislar en lugar de terminar.
- **Evidencia antes del cambio:** snapshots, logs, políticas y la configuración de cada recurso se capturan antes de la contención.
- **Aprobación proporcional al impacto:** el Nivel 1 se ejecuta solo, el Nivel 2 requiere una aprobación y el Nivel 3 requiere dos.
- **Estado registrado:** cada acción guarda el valor original, y una máquina de estados de reversión usa ese registro.
- **Independiente del entorno afectado:** la orquestación vive en la cuenta de seguridad, la identidad de break-glass no depende del IdP corporativo y la respuesta usa un canal separado.
- **Probado antes de necesitarlo:** runbooks validados en una cuenta que no sea de producción, además de ejercicios tabletop y game days periódicos.

## Arquitectura de referencia

![Arquitectura de referencia](diagrams/es/png/01-arquitectura.png)

La orquestación vive en la cuenta de seguridad y actúa en las demás cuentas mediante roles creados antes de cualquier incidente; nada depende de las cuentas afectadas para funcionar.

| Cuenta | Componentes | Papel en el break-glass |
| --- | --- | --- |
| Seguridad (delegated admin) | GuardDuty, Security Hub CSPM, EventBridge, Step Functions Lockdown y Unlock, Lambda, DynamoDB, bucket S3 de evidencia con Object Lock, notificaciones SNS y una API de aprobación firmada con IAM, CloudTrail Lake o Athena, Cost Explorer | Detecta, orquesta, recoge aprobaciones, registra el estado y guarda la evidencia |
| Administración | Organizations (OUs, SCPs, acceso root centralizado) y `OrgQuarantineRole` | Ejecuta el Nivel 3: mueve la cuenta a la OU Quarantine y aplica SCPs |
| Log Archive | Trail de organización, VPC Flow Logs, AWS Config | Guarda los logs de todas las cuentas fuera del alcance del atacante |
| Workload (Prod y Dev) | `BreakGlassContainmentRole` y `BreakGlass-IR`, creados por un StackSet | Recibe la contención de los Niveles 1 y 2 en EC2, IAM, S3, KMS y red |
| OU Quarantine | SCP que deniega todo excepto `BreakGlass-IR`, el rol de contención y los roles de Security Incident Response que agregue por su nombre exacto | Aísla la cuenta afectada en el Nivel 3 |

Los números del diagrama siguen el flujo: 1 y 2 son los disparos (automático y manual), 3 es la aprobación, 4 la ejecución, 5 el caso con AWS, 6 la contención en las cuentas de workload y 7 la cuarentena a través de la cuenta de administración.

## Flujo de ejecución por niveles

![Flujo por niveles](diagrams/es/png/02-flujo-por-niveles.png)

Cada nivel comienza solo después de su propia aprobación. El Nivel 1 siempre se ejecuta sin aprobación porque no interrumpe ningún workload.

| Nivel | Objetivo | Aprobación | Acciones principales |
| --- | --- | --- | --- |
| 1 | Preservar y diagnosticar | Ninguna; se ejecuta con el disparo | Caso en Security Incident Response, verificación de logging, evidencia, credential report, Cost Explorer, KMS |
| 2 | Contener objetivos específicos | 1 aprobador | Captura de memoria, claves desactivadas y deny-all, sesiones revocadas, instancias aisladas por security group, network ACL, S3 Block Public Access |
| 3 | Lockdown de la cuenta | 2 aprobadores de equipos distintos | Revocación de las sesiones de todos los roles, eliminación opcional de las credenciales de root, OU Quarantine con una SCP de denegación |

Un finding de alta severidad solo inicia el Nivel 1. Un responder que usa el rol de break-glass puede pedir el nivel que necesite. Los pasos manuales (contraseña de root, IdP, secretos y comunicación) avanzan en paralelo desde el inicio.

Ejemplo de SCP de cuarentena:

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

La condición `Null` mantiene en funcionamiento las sesiones de root abiertas mediante el acceso root centralizado (`sts:AssumeRoot`), para que aún sea posible eliminar las credenciales de root de una cuenta en cuarentena. Los roles exentos viven en su propio path de IAM, y una segunda SCP impide que nadie, salvo el StackSet, los modifique; así el atacante no puede editar su relación de confianza ni crear un rol parecido que pase por la excepción. Para dejar pasar también los roles de AWS Security Incident Response, agregue sus nombres exactos en sus cuentas, no un comodín.

## Flujo de reversión

![Flujo de reversión](diagrams/es/png/03-flujo-de-reversion.png)

La reversión también requiere dos aprobaciones y devuelve el acceso en cinco etapas, con aprobación entre ellas, solo después de confirmar las precondiciones.

La implementación en Terraform automatiza las etapas de OU, red e IAM, cada una con su propia aprobación; la reconstrucción, las credenciales nuevas y el borrado de las claves antiguas quedan a cargo de su equipo.

Las precondiciones son: causa raíz y punto de entrada conocidos, backdoors eliminados, un período sin actividad de las identidades y direcciones IP del atacante, y ningún finding nuevo en GuardDuty ni en IAM Access Analyzer. Las claves antiguas nunca se reactivan: el acceso vuelve con credenciales nuevas, y las antiguas se borran solo después de preservar la evidencia.

## Identidad de break-glass, aprobaciones y canal fuera de banda

La identidad de break-glass tiene que funcionar justo cuando el SSO y el IdP corporativo están bajo sospecha.

- **Rol `BreakGlass-IR` en cada cuenta:** solo puede asumirse desde la cuenta de seguridad, con MFA, y queda fuera de la SCP de cuarentena mediante `aws:PrincipalArn`.
- **Primer acceso sin el IdP:** un usuario IAM de emergencia en la cuenta de seguridad, con un dispositivo MFA de hardware y credenciales guardadas en una bóveda física o de doble custodia. Es la única excepción a la SCP que bloquea nuevos usuarios IAM.
- **Alarma en cada uso:** una regla de EventBridge sobre el `AssumeRole` del rol de break-glass avisa de inmediato al equipo de guardia. `AssumeRole` es un evento de solo lectura de CloudTrail, por lo que la regla debe recibir eventos de administración de solo lectura. Agregue también una alarma de inicio de sesión para el usuario de emergencia.
- **Aprobaciones:** Step Functions se pausa con `waitForTaskToken` y publica la solicitud en SNS (correo electrónico, o Slack y Microsoft Teams mediante Amazon Q Developer in chat applications). Los aprobadores responden con una solicitud firmada con IAM, y cada identidad distinta cuenta una vez. El Nivel 2 necesita un aprobador; el Nivel 3 necesita dos, idealmente de equipos distintos. Sin respuesta a tiempo, la solicitud escala y nunca avanza sola.
- **Canal fuera de banda:** una sala de crisis y un chat que no dependan del correo ni del SSO corporativo, acordados antes de cualquier incidente.

Decisiones que tomar antes del primer uso, como recomienda el post de AWS:

- [ ] ¿Quién aprueba aislar un sistema de producción a las 2:00 a. m.?
- [ ] ¿La prioridad es preservar la evidencia o detener al atacante lo antes posible?
- [ ] ¿Cómo se rotarán los secretos en las aplicaciones?
- [ ] ¿Quién informa a la dirección, a los clientes y a los reguladores, y en qué plazo?

## Límites y pasos manuales

El lockdown reduce el daño; no reemplaza la investigación ni las decisiones de negocio.

- **SCP de cuarentena:** no se aplica a la cuenta de administración ni a los service-linked roles, y no detiene instancias EC2 ni funciones Lambda que ya están en ejecución. Por eso el Nivel 2 aísla la red con una network ACL.
- **Credenciales ya emitidas:** las credenciales temporales duran hasta 36 horas, y las API keys de corta duración de Amazon Bedrock no se pueden revocar una por una. Revocar las sesiones de un rol también desconecta a sus usuarios legítimos.
- **Security groups:** cambiar una regla no corta las conexiones que ya están rastreadas; una network ACL sí, pero afecta a toda la subnet y no bloquea el tráfico dentro de ella.
- **Snapshots de EBS:** no capturan la memoria. La captura de memoria debe hacerse antes de detener o aislar la instancia.
- **Contraseña de root:** no hay API para cambiarla; es un paso manual.
- **IdP externo:** desactivar el usuario y restablecer credenciales en Okta o Microsoft Entra ID se hace allí, o mediante una integración separada con su API.
- **Rotación de secretos, causa raíz y comunicación:** quedan a cargo de su equipo, incluso con los roles de contención de AWS Security Incident Response desplegados.
- **Cierre del incidente:** solo después de un período sin actividad de las identidades e IPs del atacante y sin findings nuevos, con las detecciones activas después.

## Implementación

La carpeta [`terraform/`](terraform/README.es.md) despliega este diseño: un módulo de seguridad (máquinas de estados, Lambda, API de aprobación, estado, evidencia y alarmas), un módulo de administración (OU Quarantine, SCP, rol de cuarentena y los roles de las cuentas miembro mediante un StackSet) y un reenviador por región. El código de las Lambdas está en [`lambda/`](lambda/breakglass) con pruebas en [`tests/`](tests), y las solicitudes de ejemplo están en [`examples/requests/`](examples/requests). La contención llama directamente a las APIs de AWS y registra cada valor original, para que la máquina de estados Unlock pueda restaurarlo.

El código pasa sus pruebas unitarias, pero los autores aún no lo han ejecutado en una organización real. Revíselo y pruébelo primero en una organización que no sea de producción.

## Costo en standby

Desplegada e inactiva, a la espera de un incidente, la automatización cuesta USD 1,40 al mes en una cuenta: la clave de KMS y cuatro alarmas de CloudWatch son los únicos cargos fijos. Con la rotación anual activada, la clave suma USD 1,00 en el segundo año y otro USD 1,00 en el tercero, hasta un tope de USD 3,40. Precios en USD para us-east-1, sin impuestos, tomados de la AWS Price List API el 23 de diciembre de 2026.

| Servicio | Qué se despliega | Precio unitario (us-east-1) | Standby (USD/mes) |
| --- | --- | --- | --- |
| [AWS KMS](https://aws.amazon.com/kms/pricing/) | 1 clave administrada por el cliente, con rotación automática | USD 1,00 por clave al mes; +USD 1,00 en la 1.ª y la 2.ª rotación; USD 0,03 por 10 000 solicitudes (20 000 gratis al mes) | 1,00 el año 1 · 2,00 el año 2 · 3,00 desde el año 3 |
| [Amazon DynamoDB](https://aws.amazon.com/dynamodb/pricing/on-demand/) | 1 tabla on-demand con PITR | USD 0,625 por millón de escrituras; USD 0,125 por millón de lecturas; USD 0,25 por GB-mes por encima de 25 GB; PITR USD 0,20 por GB-mes | 0,00 (pocos KB) |
| [Amazon S3](https://aws.amazon.com/s3/pricing/) | 1 bucket de evidencia con versionado y Object Lock | USD 0,023 por GB-mes; USD 0,005 por 1000 solicitudes PUT | 0,00 (vacío) |
| [AWS Lambda](https://aws.amazon.com/lambda/pricing/) | 2 funciones | USD 0,20 por millón de solicitudes; USD 0,0000166667 por GB-segundo | 0,00 |
| [AWS Step Functions](https://aws.amazon.com/step-functions/pricing/) | 2 máquinas de estados Standard (Lockdown y Unlock) | USD 0,025 por 1000 transiciones de estado | 0,00 |
| [Amazon API Gateway](https://aws.amazon.com/api-gateway/pricing/) | 1 HTTP API de aprobación | USD 1,00 por millón de solicitudes | 0,00 |
| [Amazon SNS](https://aws.amazon.com/sns/pricing/) | 2 temas con suscripción por correo electrónico | 1000 correos al mes gratis, luego USD 2,00 por 100 000 | 0,00 |
| [Amazon EventBridge](https://aws.amazon.com/eventbridge/pricing/) | 3 reglas en el bus predeterminado de la región principal (disparo de GuardDuty, uso del break-glass, ejecuciones fallidas), más 2 en cada región adicional | eventos de servicios de AWS ingeridos: gratis; entrega a otra cuenta: USD 1,00 por millón | 0,00 (solo cobra cuando un evento coincide) |
| [Amazon CloudWatch Logs](https://aws.amazon.com/cloudwatch/pricing/) | 5 grupos de logs (2 Lambdas, 2 máquinas de estados, API) | USD 0,50 por GB ingerido; USD 0,03 por GB-mes almacenado | 0,00 |
| [Alarmas de Amazon CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) | 4 alarmas que avisan cuando la propia automatización falla | USD 0,10 por métrica de alarma al mes | 0,40 |
| [Amazon SQS](https://aws.amazon.com/sqs/pricing/) | 1 cola dead-letter para los destinos de EventBridge, más 1 en cada región adicional | 1 millón de solicitudes al mes gratis, luego USD 0,40 por millón | 0,00 (vacía) |
| AWS Organizations, SCPs, StackSets e IAM | OU de cuarentena, 2 SCPs, el StackSet con los roles de las cuentas miembro, roles y políticas | Sin cargo | 0,00 |
| **Total en standby** |  |  | **1,40 el año 1 · 3,40 en el tope** |

Un incidente real cuesta centavos en estos mismos servicios, ya que las ejecuciones, invocaciones y escrituras se cobran por uso. Lo que crece es el volumen de evidencia guardada en S3.

Los requisitos previos quedan fuera del total, porque su precio depende del volumen de cada cuenta y la mayoría suele estar activada ya:

| Requisito previo | Precio unitario (us-east-1) | Nota |
| --- | --- | --- |
| [Amazon GuardDuty](https://aws.amazon.com/guardduty/pricing/) | USD 4,00 por millón de eventos de CloudTrail analizados; USD 1,00 por GB de VPC Flow Logs y logs de DNS en los primeros 500 GB | 30 días de prueba gratis por cuenta; los planes de protección opt-in se cobran aparte |
| [AWS CloudTrail](https://aws.amazon.com/cloudtrail/pricing/) | Primera copia de los eventos de administración gratis; copias adicionales USD 2,00 por 100 000; eventos de datos USD 0,10 por 100 000 | El trail de organización suele ser la primera copia |
| VPC Flow Logs | USD 0,25 por GB entregado en S3 en los primeros 10 TB | Más el almacenamiento en la cuenta Log Archive |
| [AWS Security Hub CSPM](https://aws.amazon.com/security-hub/pricing/) | USD 0,001 por verificación en las primeras 100 000 por cuenta y región | 30 días de prueba gratis |
| [AWS Config](https://aws.amazon.com/config/pricing/) | USD 0,003 por elemento de configuración; USD 0,001 por evaluación de regla en las primeras 100 000 | Crece con la cantidad de recursos que cambian |
| [AWS Security Incident Response](https://aws.amazon.com/security-incident-response/pricing/) | Primeros 10 000 findings al mes gratis; luego USD 0,000676 por finding | Incluido en Enterprise Support y Unified Operations |

Fuentes de los precios: la [AWS Price List API](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json) (archivos de us-east-1 publicados entre el 10 y el 17 de diciembre de 2026) y la página de precios enlazada en cada servicio. Para otras regiones, use la [AWS Pricing Calculator](https://calculator.aws/).

## Diagramas y herramientas

| Ruta | Qué es |
| --- | --- |
| `diagrams/es/breakglass-lockdown-aws.drawio` | Diagramas editables en español (3 páginas), se abren con [draw.io](https://www.drawio.com/) |
| `diagrams/en/breakglass-lockdown-aws.drawio` | Los mismos diagramas en inglés |
| `diagrams/pt-BR/breakglass-lockdown-aws.drawio` | Los mismos diagramas en portugués de Brasil |
| `diagrams/*/png/` | Exportaciones PNG de cada página |
| `tools/gen_drawio.py` | Genera los archivos `.drawio` a partir de código; los textos se escriben en portugués y se traducen con `tools/i18n_en.json` y `tools/i18n_es.json` |
| `tools/build.sh` | Regenera los archivos `.drawio` y los PNG de los tres idiomas con Chrome headless |

Para editar un diagrama, abra el archivo `.drawio` en draw.io y exporte los PNG desde allí, o cambie `tools/gen_drawio.py` y ejecute `tools/build.sh`. Ejecutar el script sobrescribe las ediciones manuales de los archivos `.drawio`.

## Próximos pasos

- [x] Infraestructura como código: máquinas de estados de Step Functions, funciones Lambda, roles mediante StackSets y SCPs
- [ ] Un plan de pruebas y una ejecución en una organización que no sea de producción
- [ ] Documento de ejemplo para la captura de memoria
- [ ] Integración con proveedores de identidad externos (Okta, Microsoft Entra ID)

Las contribuciones y los issues son bienvenidos.

## Licencia

La documentación y los diagramas están bajo la licencia [CC BY 4.0](LICENSE-docs). El código en `lambda/`, `terraform/`, `tests/` y `tools/` está bajo la [licencia MIT](LICENSE). Los íconos de servicios de AWS de los diagramas provienen del conjunto AWS Architecture Icons incluido en draw.io y siguen sujetos a los términos de AWS.
