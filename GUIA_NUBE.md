# AWS y Azure en InfraOps

InfraOps descubre e importa instancias EC2 y Azure Virtual Machines y permite solicitar su encendido, apagado o reinicio. La ejecución requiere la aprobación de otra persona. Las consultas y acciones usan las identidades del backend configuradas por el administrador.

## Preparar la instalación

Desde Bash en Linux, aplica la nueva migración antes de arrancar la versión actualizada.

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm db:deploy
pnpm start
```

En Compose, el servicio de migraciones aplica el esquema durante el arranque. Después de actualizar la configuración de nube, vuelve a crear el contenedor de la aplicación con `docker compose up --build -d`.

## Añadir una conexión con el formulario

1. Entra como Root o Admin con alcance general y abre **AWS y Azure**.
2. Pulsa **Añadir conexión**.
3. Escribe un nombre, elige proveedor e introduce la cuenta AWS o la suscripción Azure y sus regiones.
4. Selecciona la autenticación. Para AWS puedes introducir access key, secret key y session token opcional, usar un rol del backend o un perfil instalado allí. Para Azure puedes introducir tenant ID, client ID y el valor del secreto de aplicación, o seleccionar una identidad administrada/federada o la sesión CLI de desarrollo.
5. Pulsa **Guardar conexión**. La conexión queda seleccionada en el catálogo.
6. Pulsa **Descubrir**, revisa las instancias y utiliza **Importar**.

El permiso `cloud:configure` permite registrar conexiones y se incluye inicialmente en Root y Admin. También se exige descubrimiento y alcance general. Las credenciales introducidas en el formulario se guardan cifradas con AES-256-GCM mediante Prisma. Las respuestas y la auditoría contienen los identificadores de conexión y sus metadatos públicos. La pantalla no recupera los secretos guardados.

Guardar valida los datos y los conserva. **Descubrir** realiza la comprobación real contra AWS o Azure. Las identidades de ejecución, los perfiles y las sesiones CLI deben estar disponibles en el backend o su contenedor. Azure CLI solo se admite en desarrollo y pruebas.

Las conexiones creadas desde el formulario están disponibles inmediatamente y persisten tras reiniciar. Aplica la migración de la nueva tabla antes de usar esta versión. El `.env` puede conservar `INFRAOPS_CLOUD_CONNECTIONS=[]` si todas las conexiones se registran desde el panel.

## Configuración alternativa mediante entorno

Para conexiones administradas como configuración de despliegue, añade `INFRAOPS_CLOUD_CONNECTIONS` al entorno del backend o al archivo `.env` que carga la instalación. Es un array JSON de perfiles con identificadores únicos. El panel combina estas conexiones con las guardadas por formulario. Las claves secretas de estos perfiles se suministran mediante la identidad de ejecución o variables de entorno independientes.

Ejemplo para AWS mediante una identidad de ejecución y Azure mediante identidad administrada. Sustituye los identificadores de ejemplo y elige las regiones que tu equipo administra.

```dotenv
INFRAOPS_CLOUD_CONNECTIONS='[{"id":"aws-produccion","name":"AWS Producción","provider":"aws","accountId":"123456789012","regions":["us-east-1"]},{"id":"azure-produccion","name":"Azure Producción","provider":"azure","subscriptionId":"11111111-1111-4111-8111-111111111111","regions":["eastus"],"credentialMode":"managed"}]'
```

Reinicia el backend después de cambiar la configuración. Mantén estables los identificadores de los perfiles. Una instancia importada conserva la conexión que se utilizó para importarla. Si cambias la cuenta o suscripción de ese perfil, el backend bloqueará sus operaciones por incompatibilidad de ámbito.

Los catálogos se limitan a las regiones indicadas y a 1000 resultados por consulta, con un tiempo máximo de descubrimiento. Reduce las regiones por perfil si el catálogo excede ese límite. Los errores del proveedor se presentan con un mensaje seguro.

### Identidad AWS

El perfil requiere `accountId` de doce dígitos y una lista de regiones. Antes de consultar o enviar operaciones, InfraOps comprueba la cuenta mediante STS.

Para una instalación alojada en AWS, asigna al proceso un rol IAM compatible con la cadena de credenciales del SDK. Para desarrollo, puedes añadir `"profile":"infraops"` al perfil y preparar ese perfil con las herramientas de AWS. El directorio de perfiles debe estar disponible para el usuario o contenedor que ejecuta el backend.

Otra opción es suministrar al proceso `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` y, cuando sea temporal, `AWS_SESSION_TOKEN`. Usa la gestión de secretos de tu entorno y conserva su vigencia. El JSON de conexiones contiene las referencias y el ámbito.

La política de lectura necesita `ec2:DescribeInstances`. La identidad que ejecuta las acciones también necesita `ec2:StartInstances`, `ec2:StopInstances` y `ec2:RebootInstances`. Limita las acciones a los ARN de instancias y regiones administrados. Las consultas Describe se autorizan sobre `*`, y deben combinarse con las restricciones IAM aplicables a tu organización. El backend también consulta `sts:GetCallerIdentity` para comprobar la cuenta.

`stop` usa StopInstances. Los discos, IP reservadas y otros recursos asociados pueden seguir generando costes. Los cambios de IP tras detener o desasignar una VM deben reflejarse en sus registros SSH/WinRM.

Referencias del proveedor en [DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html) y [SDK JavaScript de EC2](https://docs.aws.amazon.com/sdk-for-javascript/v3/developer-guide/javascript_ec2_code_examples.html).

### Identidad Azure

Cada conexión requiere una suscripción, regiones y un `credentialMode` explícito.

| Modo | Uso y configuración |
| --- | --- |
| `managed` | Identidad administrada del entorno Azure. Para una identidad asignada por el usuario, añade su `clientId`. |
| `workload` | Workload Identity configurada para el proceso, incluido el token federado. Puedes indicar `tenantId` y `clientId`. |
| `environment` | Service principal. Añade `tenantId`, `clientId` y `clientSecretEnv`, con el nombre de la variable de entorno que contiene su secreto. |
| `cli` | Desarrollo y pruebas mediante una sesión Azure CLI disponible para el usuario del backend. Este modo se rechaza en producción. |

Ejemplo de service principal, usando una variable independiente para el secreto.

```dotenv
INFRAOPS_CLOUD_CONNECTIONS='[{"id":"azure-empresa","name":"Azure Empresa","provider":"azure","subscriptionId":"11111111-1111-4111-8111-111111111111","regions":["eastus"],"credentialMode":"environment","tenantId":"22222222-2222-4222-8222-222222222222","clientId":"33333333-3333-4333-8333-333333333333","clientSecretEnv":"AZURE_CLIENT_SECRET"}]'
```

Suministra `AZURE_CLIENT_SECRET` desde la configuración de secretos del proceso. Para otros nombres de variable o identidades, pasa esas variables al contenedor con un override de Compose.

Azure necesita permisos de lectura de VM y de su instance view, y permisos para `Microsoft.Compute/virtualMachines/start/action`, `restart/action` y `deallocate/action`. Reader permite la parte de lectura. Configura las acciones mediante un rol personalizado limitado a las VM administradas. Una asignación restringida a recursos puede impedir el catálogo de toda la suscripción, por lo que el administrador debe habilitar la lectura del ámbito de descubrimiento.

**Apagar en Azure significa detener y desasignar la VM.** Los discos y otros recursos asociados se conservan y pueden generar costes. Las IP dinámicas pueden cambiar. El panel muestra esta consecuencia antes de solicitar y aprobar.

Referencias del proveedor en [identidad administrada](https://learn.microsoft.com/en-us/azure/developer/javascript/sdk/authentication/system-assigned-managed-identity) y [API de listado de VM](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all).

## Descubrir e importar desde el panel

1. Entra con Root o Admin con alcance general y abre **AWS y Azure**.
2. Selecciona una conexión y pulsa **Descubrir**.
3. Revisa el proveedor, la región y la instancia. Pulsa **Importar** en cada instancia que vayas a administrar.
4. Revisa las instancias importadas y pulsa **Actualizar estado** para consultar el estado actual del proveedor.

La importación verifica el identificador contra la API del proveedor. Repetirla sobre la misma instancia conserva su identificador local, sus políticas y sus solicitudes. Se registran la cuenta o suscripción, la región y el ID original.

El inventario cloud gestiona el ciclo de vida de la VM sin necesitar su contraseña del sistema operativo. Para consultar CPU, memoria y servicios internos, registra también su IP o DNS en **Servidores** con las credenciales SSH o WinRM correspondientes. El acceso de red a esas IP debe estar disponible desde InfraOps. Una VM apagada puede permanecer en el inventario cloud aunque su sistema operativo sea inaccesible.

## Permisos y alcance

| Capacidad | Permiso | Perfiles predeterminados |
| --- | --- | --- |
| Ver instancias importadas y actualizar estado | `cloud:read` | Root, Admin, Operator y Reader |
| Descubrir en cuentas configuradas | `cloud:discover` | Root y Admin, con alcance general |
| Importar | `cloud:import`, además de descubrimiento | Root y Admin, con alcance general |
| Registrar conexiones mediante formulario | `cloud:configure`, además de descubrimiento | Root y Admin, con alcance general |
| Solicitar cambios de instancia | `cloud:request` | Root, Admin y Operator |
| Aprobar, rechazar y conciliar resultados | `cloud:approve` | Root y Admin, como segunda persona |

**Usuarios y roles** incluye las instancias cloud importadas en el selector de alcance. La casilla **Todos los servidores** incluye los recursos cloud. Desmarcarla y seleccionar recursos concretos restringe el acceso a esos identificadores. Las excepciones de permisos se aplican también a estas capacidades.

La persona solicitante conserva acceso solo a sus solicitudes. Quienes pueden aprobar ven las solicitudes de recursos dentro de su alcance. El backend vuelve a comprobar los permisos y el alcance del solicitante antes de ejecutar una aprobación.

## Solicitar y ejecutar una operación

1. En **AWS y Azure**, elige Encender, Apagar o Reiniciar instancia y pulsa **Solicitar**.
2. Confirma el equipo y la operación. Para Azure, el apagado indica detener y desasignar.
3. Otra persona autorizada entra a **Aprobaciones**, revisa la sección de instancias y aprueba o rechaza.
4. El backend comprueba el estado y envía la operación al proveedor una sola vez. Encender requiere una VM detenida o desasignada. Apagar y reiniciar requieren una VM en ejecución.
5. Consulta el resultado y actualiza el estado de la instancia. Confirma la finalización desde **Aprobaciones** después de verificar el proveedor.

| Estado | Qué hacer |
| --- | --- |
| Pendiente | Esperar la decisión de otra persona. |
| Enviando | Esperar a que se complete el envío al proveedor. |
| Aceptada por el proveedor | La API aceptó la operación. Verificar su resultado antes de confirmarlo. |
| Resultado incierto | Una interrupción impidió confirmar el envío. Consultar el proveedor antes de repetir una acción. |
| Resultado confirmado | Una persona revisora confirmó la ejecución. |
| Fallida | Revisar el resultado registrado y el estado de la VM antes de solicitar otra acción. |
| Rechazada | La solicitud se cerró sin enviar la operación. |

La instancia admite una solicitud activa a la vez. Para **Confirmar resultado** o **Registrar fallo**, otra persona debe describir la comprobación realizada. Para confirmar encendido o apagado, el backend también consulta el estado esperado. Para reinicio, la comprobación humana debe verificar el reinicio real, porque una VM puede permanecer `running` durante un reboot. Si InfraOps se interrumpe durante un envío, la conciliación de una solicitud Enviando queda disponible tras dos minutos desde su aprobación.

Los SDK no reintentan automáticamente estas mutaciones. Una conciliación declara lo que verificó la persona revisora y libera el recurso para otra solicitud. Espera a que la operación anterior termine antes de registrar su cierre.

## Usar la IA y MCP

El mismo token personal del panel habilita las herramientas cloud de acuerdo con los permisos de su propietario.

| Herramienta | Operación |
| --- | --- |
| `cloud.instances` | Listar instancias ya importadas y autorizadas. |
| `cloud.refresh` | Actualizar el estado del proveedor para un ID local. |
| `cloud.request_action` | Solicitar `start`, `stop` o `restart` para un ID local. |
| `cloud.actions` | Consultar solicitudes visibles para la cuenta. |

El descubrimiento, la importación, la aprobación y la conciliación se realizan mediante sesión humana del panel. Las credenciales cloud se resuelven en el backend.

## Verificación de la instalación

Las pruebas automatizadas usan adaptadores controlados y PostgreSQL temporal para permisos, migraciones, idempotencia y concurrencia. Antes de habilitar una conexión corporativa, verifica con una VM de pruebas la identidad, las regiones, la lectura del estado y una solicitud aprobada. Los datos y las identidades de cada cuenta se configuran en su instalación.
