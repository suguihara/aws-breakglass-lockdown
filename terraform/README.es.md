# Implementación en Terraform

**Idioma:** [English](README.md) (versión de referencia) · [Português (Brasil)](README.pt-BR.md) · Español

La versión de referencia es la versión en inglés. Este archivo es una traducción; si hay diferencias, prevalece el texto en inglés.

Esta carpeta despliega la automatización de break-glass y lockdown descrita en el [README principal](../README.es.md). Lea los [límites](#límites) antes de desplegarla, y pruébela primero en una organización que no sea de producción.

> **Estado:** las pruebas unitarias (Python con moto, Terraform con providers simulados) pasan, pero los autores aún no han ejecutado el código en una organización real de AWS. Trátelo como un punto de partida que usted revisa y prueba, no como un producto terminado.

## Contenido

- [Qué se despliega](#qué-se-despliega)
- [Antes de desplegar](#antes-de-desplegar)
- [Desplegar](#desplegar)
- [Ejecutar](#ejecutar)
- [Aprobaciones](#aprobaciones)
- [Reversión (Unlock)](#reversión-unlock)
- [Qué cambia cada nivel](#qué-cambia-cada-nivel)
- [Límites](#límites)
- [Pruebas](#pruebas)

## Qué se despliega

| Módulo | Cuenta | Recursos |
| --- | --- | --- |
| [`modules/security`](modules/security) | Seguridad (respuesta a incidentes) | Máquinas de estados Lockdown y Unlock, Lambdas de acciones y de aprobación, API de aprobación autenticada con IAM, tabla de estado en DynamoDB, bucket S3 de evidencia con Object Lock, clave de KMS, temas de SNS, disparo de GuardDuty, rol de entrada de break-glass con alarma de uso, políticas de operador y de aprobador, alarmas de automonitoreo y cola dead-letter de EventBridge |
| [`modules/management`](modules/management) | Administración | OU y SCP Quarantine, una SCP que protege los roles de break-glass en toda la organización, `BreakGlassOrgQuarantineRole`, un StackSet administrado por el servicio que crea `BreakGlassContainmentRole` y `BreakGlass-IR` en el path `/breakglass/` de las cuentas miembro |
| [`modules/alarm_region`](modules/alarm_region) | Seguridad, una vez por cada región adicional | Reenvía los findings de GuardDuty y el uso del rol de break-glass a la región principal, con reintentos y cola dead-letter (alarma opcional mediante `alarm_topic_arn`) |
| [`examples/complete`](examples/complete) | Ambas | Los tres módulos conectados |

El código de las Lambdas está en [`../lambda/breakglass`](../lambda/breakglass) y Terraform lo empaqueta. La contención llama directamente a las APIs de AWS; no se usan los runbooks `AWSSupport-Contain*` de AWS, así que cada valor original queda registrado en un solo lugar y la máquina de estados Unlock puede restaurarlo.

## Antes de desplegar

Esto debe estar listo primero:

1. **AWS Organizations con todas las funciones**, y credenciales de Terraform para la cuenta de administración y para la cuenta de seguridad.
2. **GuardDuty** con la cuenta de seguridad como administrador delegado, en cada región que use. Sin él, solo las solicitudes manuales inician la automatización.
3. **Un trail de CloudTrail en la cuenta de seguridad que registre los eventos de administración de solo lectura** (ReadWriteType `All`). `AssumeRole` es un evento de solo lectura; sin esto, la alarma de uso del break-glass nunca se dispara. Un trail de organización lo cubre.
4. **Acceso de confianza para CloudFormation StackSets** en Organizations, para que el StackSet administrado por el servicio pueda desplegar los roles de las cuentas miembro.
5. **AWS Security Incident Response** (opcional). Con `case_provider = "security-ir"`, el Nivel 1 abre un caso en la cuenta de seguridad. Sin suscripción, configure `case_provider = "none"` y abra un caso de AWS Support a mano.
6. **Acceso root centralizado** (solo si activa `delete_root_credentials`): acceso de confianza para IAM en Organizations, y luego configure `manage_centralized_root_access = true` o actívelo por otro medio.
7. **Un principal de emergencia** para `breakglass_trusted_principal_arns`: por ejemplo, un usuario IAM en la cuenta de seguridad con un dispositivo MFA de hardware, fuera del proveedor de identidad corporativo.

Defina quiénes son los operadores (inician ejecuciones) y los aprobadores (responden a las compuertas). Los aprobadores deben ser usuarios de IAM Identity Center o usuarios IAM: la API rechaza otros roles, porque quien los asume elige su propio nombre de sesión.

Por defecto, el módulo de administración adjunta una SCP de protección a la raíz de la organización (`protect_breakglass_roles`). Deniega los cambios en los roles de `/breakglass/` a todos excepto a los roles de ejecución del StackSet (`stacksets-exec-*`). Verifique que no entre en conflicto con su forma de administrar IAM, o dirija `protect_target_ids` a OUs específicas.

## Desplegar

```bash
cd terraform/examples/complete
cp terraform.tfvars.example terraform.tfvars   # edite los IDs de cuenta, los principals y los correos
terraform init
terraform apply -target=module.security        # los roles de las cuentas miembro confían en roles creados aquí
terraform apply
```

Después del apply:

- Confirme las suscripciones de correo de SNS (cada dirección recibe un correo de confirmación).
- Suscriba al equipo de guardia al tema de escalamiento. Además de los timeouts y del uso del rol de break-glass, recibe las alertas de automonitoreo: ejecuciones de Lockdown o Unlock que fallan, exceden el tiempo o se abortan, errores en cualquiera de las dos Lambdas o en la API de aprobación, y cualquier disparo o alerta que EventBridge no pudo entregar, que queda en la cola dead-letter (`events_dlq_url`).
- Asigne `operator_policy_arn` y `approver_policy_arn` a las personas correctas, por ejemplo mediante permission sets de IAM Identity Center en la cuenta de seguridad.
- Verifique que las instancias del StackSet terminaron en todas las cuentas destino (consola de CloudFormation, StackSets).
- Ejecute un Nivel 1 en una cuenta de prueba, luego un Nivel 2 sobre una instancia y un usuario desechables, y luego un Unlock.

Variables que más cambian el comportamiento:

| Variable | Valor por defecto | Efecto |
| --- | --- | --- |
| `auto_max_tier` | `1` | Nivel más alto que puede pedir un finding de GuardDuty. Por encima de 1, igual espera aprobación. |
| `auto_trigger_min_severity` | `7` | Severidad de GuardDuty que inicia el Nivel 1 |
| `approval_timeout_seconds` / `max_escalations` | `1800` / `3` | Cuánto espera cada compuerta y cuántas veces escala antes de detenerse |
| `protected_account_ids` | `[]` | Cuentas que nunca se contienen; las de administración y seguridad siempre están protegidas |
| `exempt_role_patterns` / `scp_exempt_role_patterns` | `[]` | Roles adicionales que el Nivel 3 no toca y que la SCP de cuarentena deja pasar. Use nombres exactos, como los roles de AWS Security Incident Response en sus cuentas, y agréguelos a `protected_role_arn_patterns`. |
| `event_retry_max_age_seconds` / `event_retry_attempts` | `3600` / `10` | Cuánto tiempo y cuántas veces EventBridge reintenta un disparo o una alerta antes de enviarlo a la cola dead-letter |
| `protect_breakglass_roles` | `true` | SCP de organización que impide que nadie, salvo el StackSet, modifique los roles de break-glass |
| `delete_root_credentials` | `false` | El Nivel 3 borra las credenciales de root de las cuentas miembro. Unlock no puede deshacerlo. Configúrelo en ambos módulos. |
| `memory_capture_document` | `""` | Documento de SSM que se ejecuta en las instancias antes del aislamiento; vacío significa capturar la memoria a mano |
| `evidence_object_lock_mode` | `GOVERNANCE` | `COMPLIANCE` hace que la evidencia no se pueda borrar hasta que termine la retención, ni siquiera por root |

## Ejecutar

Un finding de GuardDuty igual o superior al umbral de severidad inicia el Nivel 1 por sí solo. Para iniciarlo a mano, use la política de operador y una de las [solicitudes de ejemplo](../examples/requests):

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw lockdown_state_machine_arn)" \
  --input file://../../../examples/requests/tier2-contain.json
```

Una solicitud indica las cuentas, las regiones, el nivel y los objetivos:

| Campo | Significado |
| --- | --- |
| `accounts` | IDs de cuenta de 12 dígitos dentro del alcance |
| `regions` | Regiones que revisa el Nivel 1; por defecto, `default_regions` |
| `requested_tier` | 1, 2 o 3 |
| `start_time` | Primera señal del evento; por defecto, hace 24 horas |
| `targets` | `access_keys`, `users`, `roles`, `instances`, `subnets`, `buckets`, cada ítem con su `account` |
| `incident_id` | Continúa un incidente existente (por ejemplo, para escalar al Nivel 3) y omite el Nivel 1 |

Los resúmenes de cada nivel van al tema de notificación y, cuando existe un caso, al caso de Security Incident Response. La evidencia va a `s3://<evidence bucket>/<incident id>/`.

## Aprobaciones

Cada compuerta publica una solicitud en el tema de notificación con los comandos para responderla. Los aprobadores responden con sus propias credenciales de AWS:

```bash
python3 tools/approve.py --api "$(terraform output -raw approval_api_url)" \
  --incident inc-20261223-101500-a1b2 --gate tier2 --decision approve
```

| Compuerta | Aprobaciones | Después |
| --- | --- | --- |
| `tier2` | 1 | Contención del Nivel 2 |
| `tier3` | 2, de identidades distintas | Lockdown del Nivel 3 |
| `unlock` | 2, de identidades distintas | Comienza el Unlock |
| `unlock-organization`, `unlock-network`, `unlock-iam` | 1 cada una | Se restaura esa etapa |

La API acepta solo solicitudes firmadas con SigV4, y solo de usuarios IAM y sesiones de IAM Identity Center. Cuenta personas, no ARNs: el nombre de usuario de un usuario IAM y el nombre de sesión de una sesión de Identity Center (el nombre de usuario, que quien llama no puede elegir) se comparan sin distinguir mayúsculas, así que una persona con dos permission sets, o con un usuario IAM del mismo nombre, cuenta una vez.

Las aprobaciones pertenecen a la ejecución que las pidió: las aprobaciones dadas a una ejecución detenida nunca cuentan para una nueva. Un rechazo detiene la ejecución, incluso uno dado mientras la compuerta estaba escalando. Sin respuesta a tiempo, la compuerta escala al tema de escalamiento y vuelve a preguntar, hasta `max_escalations` veces, y luego se detiene; nunca avanza sola. Ejecute una sola ejecución por incidente a la vez.

La Lambda verifica la aprobación por sí misma antes del Nivel 2, del Nivel 3 y de cada etapa del Unlock, así que invocarla fuera de Step Functions no se salta ninguna compuerta. Quien solicita una ejecución no queda excluido de aprobarla; hágalo cumplir mediante el proceso.

## Reversión (Unlock)

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw unlock_state_machine_arn)" \
  --input '{"incident_id": "inc-20261223-101500-a1b2"}'
```

Unlock necesita dos aprobaciones para comenzar y una por etapa, en este orden: **organization** (la cuenta vuelve a su OU original), **network** (security groups, network ACLs, S3 Block Public Access), **iam** (se borran las políticas `BreakGlassDenyAll`; nada de lo guardado en la tabla se vuelve a escribir en IAM). Cada etapa restaura cada objetivo una vez, desde el valor registrado antes de que el incidente lo cambiara por primera vez, y una etapa reintentada trata como restaurados los recursos que ya no existen.

La automatización nunca deshace lo siguiente, y el resumen final lo lista: access keys desactivadas, sesiones revocadas (las políticas `AWSRevokeOlderSessions` quedan hasta que usted las elimine), claves de KMS reactivadas en el Nivel 1 y credenciales de root borradas. Emita credenciales nuevas en lugar de reactivar las antiguas.

## Qué cambia cada nivel

| Nivel | Cambio | Registrado para el Unlock |
| --- | --- | --- |
| 1 | Caso, verificación de logging, evidencia y snapshots, credential report, costo por región y servicio, se restauran las claves de KMS programadas para borrado | Los cambios de KMS solo se informan |
| 2 | Access keys desactivadas; política inline `BreakGlassDenyAll` en los usuarios; `AWSRevokeOlderSessions` en los roles; instancias movidas a un security group sin reglas; subnets movidas a una network ACL vacía; S3 Block Public Access en los buckets | Se restauran los security groups, las asociaciones de network ACL, la configuración de Block Public Access y las políticas deny-all; las claves y las sesiones se informan |
| 3 | Primero la cuenta pasa a la OU Quarantine; luego se revocan las sesiones de todos los roles excepto los service-linked, los reservados de AWS, los roles de break-glass en su path y los roles exentos; borrado opcional de las credenciales de root | Se restaura la OU; las sesiones y las credenciales de root se informan |

## Límites

- **Workloads en ejecución:** la SCP de cuarentena no detiene instancias ni funciones que ya están en ejecución, y no se aplica a la cuenta de administración ni a los service-linked roles. Use el aislamiento de red del Nivel 2 para las instancias en ejecución.
- **Security groups y conexiones rastreadas:** reemplazar un security group no corta las conexiones ya rastreadas; la network ACL sí, pero afecta a toda la subnet.
- **Memoria:** el aislamiento puede cortar el camino del agente de SSM. Capture la memoria antes de aprobar el Nivel 2, o configure `memory_capture_document`.
- **Cuentas grandes:** cada ejecución de Lambda tiene 15 minutos. El Nivel 3 procesa una cuenta por ejecución (hasta 5 en paralelo) y pone la cuenta en cuarentena antes de revocar las sesiones, así que un timeout la deja igualmente en cuarentena; una cuenta con miles de roles puede necesitar dividir más la revocación.
- **Reejecuciones e incidentes superpuestos:** escalar un incidente vuelve a ejecutar el Nivel 2 (y vuelve a pedir su aprobación); los objetivos que el incidente ya contuvo se omiten. Las instancias y subnets ya aisladas por otro incidente también se omiten, y siguen contenidas hasta que ese incidente se desbloquee.
- **La cuenta de seguridad es la raíz de confianza:** cualquiera allí que pueda invocar la Lambda de acciones, escribir en la tabla de estado o llamar a `states:SendTaskSuccess` puede debilitar los controles. Limite esos permisos a los roles de la propia automatización.
- **Tamaño de la evidencia en Lambda:** la exportación del historial de eventos de CloudTrail se detiene en `event_history_max` eventos por cuenta y región. Use CloudTrail Lake o Athena para el historial completo.
- **Regiones:** los findings de GuardDuty y el uso del rol de break-glass fuera de la región principal llegan a ella solo mediante `alarm_region`. No se probaron reglas de EventBridge que reenvíen eventos de solo lectura entre regiones.
- **Nombres en la excepción de la SCP:** verifique los nombres de los roles que AWS Security Incident Response crea en sus cuentas y ajuste `scp_exempt_role_patterns` y `exempt_role_patterns`.
- **Proveedores de identidad externos, la contraseña de root y la rotación de secretos** siguen siendo manuales.

## Pruebas

```bash
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/ruff check .                       # lint (reglas en ruff.toml)
.venv/bin/pytest tests                       # código de las Lambdas contra moto
terraform fmt -check -recursive terraform
cd terraform/modules/security && terraform init -backend=false && terraform test
cd ../management && terraform init -backend=false && terraform test
```

Las pruebas de Terraform usan providers simulados, así que no necesitan credenciales de AWS. Verifican las conexiones y los valores por defecto, no el comportamiento de AWS.

El [workflow de CI](../.github/workflows/ci.yml) ejecuta todo esto en cada push y pull request, con Python 3.12 (el runtime de las Lambdas): lint, pruebas unitarias, `terraform fmt`, `validate` en todos los módulos y en el ejemplo, y `terraform test`. También regenera los tres archivos `.drawio` y falla si difieren de los del repositorio. No necesita credenciales de AWS y solo pide lectura del repositorio; las actions quedan fijadas a un commit y Dependabot propone actualizaciones una vez al mes.
