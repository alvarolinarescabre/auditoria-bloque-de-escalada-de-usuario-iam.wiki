Auditoría y Bloqueo de Escalada de Privilegios en Tiempo Real

## 🎯 Objetivo de la Práctica
Implementar un sistema de Respuesta a Incidentes (IR) impulsado por eventos que detecte de forma instantánea cualquier intento de escalada de privilegios en AWS IAM (como un usuario intentando auto-asignarse permisos de administrador). El sistema aislará automáticamente la identidad comprometida en milisegundos sin intervención humana.

## 🏛️ Arquitectura de la Solución

El sistema funciona bajo el paradigma de gobernanza reactiva utilizando los siguientes componentes nativos:

1. **El Sensor (AWS CloudTrail):** Registra todas las llamadas a la API de IAM (`AttachUserPolicy`, `PutUserPolicy`).
2. **El Bus de Eventos (Amazon EventBridge):** Filtra en tiempo real los logs de CloudTrail buscando patrones de modificación de políticas.
3. **El Motor de Remediación (AWS Lambda):** Ejecuta código Python (Boto3) para inyectar una política de denegación absoluta (`DenyAll`) al usuario atacante.

## 📋 Requisitos Previos

| Servicio / Herramienta | Descripción del Requisito |
| :--- | :--- |
| **AWS CloudTrail** | Debe existir un *Trail* activo en la cuenta registrando eventos de gestión (*Management Events*). |
| **AWS CLI** | Configurada localmente con credenciales de administrador para realizar el despliegue. |
| **Permisos IAM** | Capacidad para desplegar *stacks* y crear Roles IAM (`CAPABILITY_NAMED_IAM`). |

---

## 🚀 Despliegue de Infraestructura como Código (IaC)

Toda la arquitectura (incluyendo el código Python de la función Lambda) está encapsulada en una única plantilla de AWS CloudFormation para garantizar su inmutabilidad.

### 1. Plantilla YAML (`iam-quarantine-remediation.yaml`)

Crea un archivo llamado `iam-quarantine-remediation.yaml` en tu repositorio y pega el siguiente contenido:

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Práctica Avanzada SecOps: Detección y bloqueo en tiempo real de escalada de privilegios
  utilizando CloudTrail, EventBridge y una función Lambda en Python.

Resources:
  # ==============================================================================
  # 1. POLÍTICA DE CUARENTENA: La "camisa de fuerza"
  # ==============================================================================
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

  # ==============================================================================
  # 2. ROL DE EJECUCIÓN LAMBDA: Permisos del motor
  # ==============================================================================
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

  # ==============================================================================
  # 3. FUNCIÓN LAMBDA: Código Python (Boto3)
  # ==============================================================================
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

  # ==============================================================================
  # 4. REGLA DE EVENTBRIDGE: El sensor de eventos
  # ==============================================================================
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

  # ==============================================================================
  # 5. PERMISO LAMBDA: Integración con EventBridge
  # ==============================================================================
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

### 2. Comando de Ejecución (AWS CLI)

Abre tu terminal en el directorio donde guardaste el archivo y lanza el despliegue:

```bash
aws cloudformation deploy \
  --template-file iam-quarantine-remediation.yaml \
  --stack-name SecOps-IAM-Quarantine \
  --capabilities CAPABILITY_NAMED_IAM

```

---

## 🧪 Pruebas y Validación (Chaos Engineering)

Para validar la efectividad de la automatización, realizaremos un simulacro controlado.

### Fase 1: Preparar la prueba

1. Ve a la consola de IAM y crea un usuario de prueba llamado `hacker-interno`.
2. Asígnale acceso a la consola de AWS con contraseña.
3. Asígnale temporalmente una política que le permita usar IAM (ej. `IAMFullAccess`) para simular un usuario con privilegios excesivos.

### Fase 2: Simular la intrusión

1. Inicia sesión en la consola de AWS utilizando las credenciales de `hacker-interno`.
2. Dirígete a **IAM -> Usuarios**, selecciona tu propio usuario (`hacker-interno`) y haz clic en **Añadir permisos**.
3. Busca y adjúntate la política `AdministratorAccess`. La acción tendrá éxito inicialmente.
4. Inmediatamente después, intenta ir a otro servicio (ej. EC2) o crear una llave de acceso.

> **✅ Resultado Esperado:** En un lapso de 2 a 3 segundos, la consola se llenará de errores de *Access Denied*. La función Lambda ha detectado la escalada y te ha puesto en cuarentena.

---

## 🔍 Trazabilidad y Evidencia Forense

Si necesitas demostrar en una auditoría que la infraestructura responde de forma autónoma a los ataques, recolecta la siguiente evidencia:

1. **Estado en IAM:** Inicia sesión con un administrador real. Verás que el usuario `hacker-interno` ahora tiene adjunta la política `DenyAllSecOpsQuarantine`.
2. **Logs de CloudWatch:** Dirígete a `/aws/lambda/SecOps-IAM-Quarantine`. En el flujo de registros (Log Stream) encontrarás el siguiente rastro de ejecución del código Python:
```text
[INFO] ⚠️ Detectada acción 'AttachUserPolicy' por el usuario 'hacker-interno'.
[INFO] ✅ Usuario 'hacker-interno' aislado exitosamente.

```
