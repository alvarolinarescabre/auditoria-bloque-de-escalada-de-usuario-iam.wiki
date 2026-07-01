# Auditoría y Bloqueo de Escalada de Privilegios en Tiempo Real

## 🎯 Objetivo de la Práctica
Implementar un sistema de Respuesta a Incidentes (IR) impulsado por eventos que detecte de forma instantánea cualquier intento de escalada de privilegios en AWS IAM. El sistema aislará automáticamente la identidad comprometida en milisegundos.

## 🏛️ Arquitectura de la Solución

El sistema funciona bajo el paradigma de gobernanza reactiva:
1. **El Sensor (AWS CloudTrail):** Registra las llamadas a la API de IAM (`AttachUserPolicy`, `PutUserPolicy`).
2. **El Bus de Eventos (Amazon EventBridge):** Filtra en tiempo real los logs buscando patrones maliciosos.
3. **El Motor de Remediación (AWS Lambda):** Ejecuta código Python para inyectar una política `DenyAll` al usuario atacante.

---

## ⚠️ Requisitos Previos Críticos (¡No saltar!)

Para que esta arquitectura orientada a eventos funcione, es obligatorio preparar el entorno. 

### 1. Encender AWS CloudTrail
Si CloudTrail está apagado, EventBridge será "ciego" y no detectará la escalada de privilegios.
1. Ve a la consola de AWS (Región: **Norte de Virginia / us-east-1**).
2. Abre **CloudTrail** -> **Trails (Registros)** -> **Create trail**.
3. **Name:** `SecOps-Audit-Trail`.
4. **Storage:** Deja que cree un nuevo bucket S3 por defecto.
5. **KMS:** *Desmarca* la casilla "Log file SSE-KMS encryption" (para simplificar la prueba). Haz clic en *Next*.
6. **Event type:** Asegúrate de marcar **Management events** (Lectura y Escritura). Haz clic en *Next* y luego en *Create trail*.
7. Verifica que el estado diga **Logging: ON**.

---

## 🚀 Despliegue de Infraestructura como Código (IaC)

Toda la arquitectura (políticas, roles, reglas y código Python) está encapsulada en una única plantilla de CloudFormation.

### 1. Plantilla YAML (`iam-quarantine-remediation.yaml`)

Crea un archivo llamado `iam-quarantine-remediation.yaml` en tu repositorio y pega el siguiente contenido:

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Práctica Avanzada SecOps: Detección y bloqueo en tiempo real de escalada de privilegios
  utilizando CloudTrail, EventBridge y Lambda (Despliegue obligatorio en us-east-1).

Resources:
  QuarantinePolicy:
    Type: 'AWS::IAM::ManagedPolicy'
    Properties:
      ManagedPolicyName: 'DenyAllSecOpsQuarantine'
      Description: 'Política restrictiva absoluta aplicada automáticamente a usuarios comprometidos.'
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Deny
            Action: '*'
            Resource: '*'

  LambdaSecOpsRole:
    Type: 'AWS::IAM::Role'
    Properties:
      RoleName: 'LambdaIAMQuarantineRole'
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'lambda.amazonaws.com'
            Action: 'sts:AssumeRole'
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
      Policies:
        - PolicyName: 'AttachQuarantinePolicy'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: 'iam:AttachUserPolicy'
                Resource: '*'

  PrivilegeEscalationRemediationFunction:
    Type: 'AWS::Lambda::Function'
    Properties:
      FunctionName: 'SecOps-IAM-Quarantine'
      Runtime: 'python3.12'
      Handler: 'index.lambda_handler'
      Role: !GetAtt LambdaSecOpsRole.Arn
      Timeout: 10
      Environment:
        Variables:
          DENY_POLICY_ARN: !Ref QuarantinePolicy
      Code:
        ZipFile: |
          import boto3
          import logging
          import os

          logger = logging.getLogger()
          logger.setLevel(logging.INFO)
          iam = boto3.client('iam')

          def lambda_handler(event, context):
              deny_policy_arn = os.environ['DENY_POLICY_ARN']
              
              try:
                  detail = event.get('detail', {})
                  event_name = detail.get('eventName')
                  user_identity = detail.get('userIdentity', {})
                  attacker_username = user_identity.get('userName')
                  
                  if not attacker_username:
                      logger.info("El evento no fue provocado por un usuario IAM. Ignorando.")
                      return {"status": "Ignored"}
                      
                  logger.warning(f"⚠️ Detectada acción '{event_name}' por el usuario '{attacker_username}'.")
                  
                  iam.attach_user_policy(
                      UserName=attacker_username,
                      PolicyArn=deny_policy_arn
                  )
                  
                  logger.info(f"✅ Usuario '{attacker_username}' aislado exitosamente.")
                  return {"status": "User isolated", "user": attacker_username}

              except Exception as e:
                  logger.error(f"Error procesando la remediación: {str(e)}")
                  raise e

  IamSecurityRule:
    Type: 'AWS::Events::Rule'
    Properties:
      Name: 'Detect-IAM-Privilege-Escalation'
      Description: 'Captura intentos de modificación de políticas IAM a través de CloudTrail.'
      State: 'ENABLED'
      EventPattern:
        source:
          - 'aws.iam'
        detail-type:
          - 'AWS API Call via CloudTrail'
        detail:
          eventSource:
            - 'iam.amazonaws.com'
          eventName:
            - 'AttachUserPolicy'
            - 'PutUserPolicy'
            - 'CreateAccessKey'
      Targets:
        - Arn: !GetAtt PrivilegeEscalationRemediationFunction.Arn
          Id: 'TargetLambdaFunction'

  PermissionForEventsToInvokeLambda:
    Type: 'AWS::Lambda::Permission'
    Properties:
      FunctionName: !Ref PrivilegeEscalationRemediationFunction
      Action: 'lambda:InvokeFunction'
      Principal: 'events.amazonaws.com'
      SourceArn: !GetAtt IamSecurityRule.Arn

Outputs:
  LambdaFunctionName:
    Value: !Ref PrivilegeEscalationRemediationFunction
  QuarantinePolicyArn:
    Value: !Ref QuarantinePolicy

```

### 2. Comando de Ejecución (Obligatorio en `us-east-1`)

> **El "Secreto" de IAM:** AWS IAM es un servicio global. Por diseño, CloudTrail siempre envía los eventos de IAM al bus de EventBridge de la región **Norte de Virginia (us-east-1)**, sin importar de dónde sea el usuario. Si despliegas esta infraestructura en otra región, nunca capturará los eventos.

Abre tu terminal y ejecuta el despliegue forzando la región con la bandera `--region us-east-1`:

```bash
aws cloudformation deploy \
  --template-file iam-quarantine-remediation.yaml \
  --stack-name SecOps-IAM-Quarantine \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1

```

---

## 🧪 Pruebas y Validación (Chaos Engineering)

Para validar la efectividad de la automatización, realizaremos un simulacro de intrusión.

### Fase 1: Preparar al atacante

1. Ve a la consola de IAM y crea un usuario de prueba llamado `hacker-interno`.
2. Asígnale acceso a la consola de AWS con contraseña.
3. Asígnale temporalmente una política que le permita usar IAM (ej. `IAMFullAccess`) para simular un usuario con privilegios excesivos.

### Fase 2: Simular la intrusión

1. Inicia sesión en la consola de AWS utilizando las credenciales de `hacker-interno`.
2. Dirígete a **IAM -> Usuarios**, selecciona tu propio usuario (`hacker-interno`) y haz clic en **Añadir permisos**.
3. Busca y adjúntate la política `AdministratorAccess`. La interfaz te dirá que la acción tuvo éxito.
4. **El Bloqueo:** Inmediatamente después, intenta ir a otro servicio (ej. EC2) o crear una llave de acceso.
* *Resultado:* La consola se llenará de errores de **Access Denied**. Has sido puesto en cuarentena.



---

## 🔍 Trazabilidad y Evidencia Forense (Auditoría)

Para demostrar en una auditoría que la infraestructura responde de forma autónoma:

1. **Estado en IAM:** Inicia sesión con tu administrador real. Verás que el usuario `hacker-interno` ahora tiene adjunta la política `DenyAllSecOpsQuarantine`.
2. **Logs de CloudWatch:** Dirígete a **CloudWatch -> Log groups** (asegúrate de estar en `us-east-1`). Entra a `/aws/lambda/SecOps-IAM-Quarantine` y revisa el flujo de registros. Encontrarás la evidencia exacta de la ejecución:
```text
[INFO] ⚠️ Detectada acción 'AttachUserPolicy' por el usuario 'hacker-interno'.
[INFO] ✅ Usuario 'hacker-interno' aislado exitosamente.

```