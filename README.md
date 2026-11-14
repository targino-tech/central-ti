# Central TI — backend

API em Python/FastAPI para inventário de ativos, monitoramento da infraestrutura e integrações de TI. O projeto usa SQLAlchemy e migrações Alembic, SQLite no desenvolvimento e PostgreSQL no Docker. Não inclui frontend.

## Funcionalidades implementadas

| Módulo | Comportamento |
| --- | --- |
| Inventário | Cadastro e busca de impressoras, APs, PCs, servidores, switches e domínios; responsável e localização |
| PCs Windows | Agente PowerShell envia inventário de hardware/SO e telemetria de CPU, memória, maior ocupação de disco e uptime |
| Impressoras | Consulta SNMP v2c somente leitura: uptime e nível do primeiro suprimento quando disponível |
| UniFi | API oficial Network Integration: inventário de dispositivos adotados e estado de comunicação |
| Google Admin | Directory API: sincronização paginada de usuários e suspensão |
| Active Directory | LDAPS com certificado validado: sincronização paginada de usuários e estado habilitado/desabilitado |
| Cloudflare | Sincronização paginada de zonas, estado e pausa; nenhuma alteração de DNS |
| Monitoramento | Métricas históricas, alertas por limites, reconhecimento, resolução e reabertura automática, detecção de ausência de comunicação |
| Suporte remoto | Vínculo com dispositivo no portal externo, solicitação com motivo, registro de referência de consentimento, abertura do portal e auditoria |
| Acesso | Perfis `admin`, `technician` e `viewer`; senhas Argon2, tokens de sessão revogáveis, tokens individuais de agentes |
| Operação | Dashboard agregado, logs de sincronização, auditoria, health checks, worker periódico, Docker e CI |

As integrações ficam desativadas enquanto faltarem configurações. Nenhuma credencial real acompanha o projeto. Os testes dos conectores simulam as respostas externas; a homologação com os equipamentos e os tenants reais ainda é necessária.

## Executar localmente

Instale o [uv](https://docs.astral.sh/uv/getting-started/installation/). Ele pode instalar o Python 3.12 automaticamente.

```powershell
Copy-Item .env.example .env
uv sync --frozen --python 3.12
uv run alembic upgrade head
uv run python -m app.cli create-admin --email admin@empresa.com.br --name "Administrador TI"
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

A CLI solicita a senha sem exibi-la. Não há administrador padrão nem cadastro público. Em outro terminal, execute o coletor:

```powershell
uv run python -m app.worker
# Para executar apenas um ciclo:
uv run python -m app.worker --once
```

Documentação interativa: `http://127.0.0.1:8000/docs`. OpenAPI: `/openapi.json`. Liveness: `/health/live`. Readiness, incluindo esquema do banco: `/health/ready`.

Para redefinir uma senha localmente e invalidar todas as sessões dessa conta:

```powershell
uv run python -m app.cli reset-password --email admin@empresa.com.br
```

## Executar com Docker e PostgreSQL

Crie `.env` a partir do exemplo e defina `POSTGRES_PASSWORD` com uma senha forte, preferencialmente alfanumérica para evitar caracteres reservados na URL de conexão.

```powershell
docker compose up --build -d
docker compose exec api python -m app.cli create-admin --email admin@empresa.com.br --name "Administrador TI"
docker compose logs -f worker
```

O serviço `migrate` aplica as migrações antes de iniciar API e worker. O banco persiste no volume `postgres_data`; sua porta não é publicada. A API fica vinculada a `127.0.0.1:8000`. Configure um proxy HTTPS para acesso dos agentes e do frontend. O diretório `secrets/` é montado somente para leitura; arquivos usados por integrações devem ser legíveis pelo usuário do contêiner.

Não foi possível executar Docker neste ambiente de desenvolvimento; os testes locais usam SQLite. Valide o Compose e a conexão PostgreSQL no ambiente de implantação.

## Uso da API

As rotas de negócio usam o prefixo `/api/v1`. Faça login enviando JSON para `/auth/login` e envie o token retornado em `Authorization: Bearer TOKEN`. O logout revoga a sessão corrente. As sessões expiram em oito horas por padrão. Dez falhas por conta ou cinquenta por IP em quinze minutos bloqueiam novas tentativas nesse período. Em produção, configure também o limite de requisições no proxy. Como a aplicação não confia em cabeçalhos de proxy por padrão, clientes atrás de um proxy compartilham o limite por IP até a configuração explícita de proxies confiáveis.

Exemplo PowerShell:

```powershell
$credential = Get-Credential -UserName admin@empresa.com.br
$body = @{ email = $credential.UserName; password = $credential.GetNetworkCredential().Password } | ConvertTo-Json
$session = Invoke-RestMethod http://127.0.0.1:8000/api/v1/auth/login -Method Post -ContentType application/json -Body $body
$headers = @{ Authorization = "Bearer $($session.access_token)" }
$asset = Invoke-RestMethod http://127.0.0.1:8000/api/v1/assets -Method Post -Headers $headers -ContentType application/json -Body '{"name":"PC Financeiro","kind":"computer","location":"Matriz"}'
$agent = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/assets/$($asset.id)/agent-token" -Method Post -Headers $headers
# O token do agente é exibido uma única vez. Grave-o em arquivo com ACL restrita no PC.
```

| Rotas principais | Permissão |
| --- | --- |
| `GET /auth/me`, `/assets`, `/assets/{id}`, `/assets/{id}/metrics`, `/alerts`, `/dashboard` | Usuário autenticado |
| `POST /assets`, `/users`, `/assets/{id}/agent-token`, `/assets/{id}/agent-token/revoke` | Administrador |
| `GET /users`, `POST /users/{id}/deactivate` | Administrador |
| `PATCH /assets/{id}`, `POST /alerts/{id}/acknowledge`, `/monitoring/evaluate` | Técnico ou administrador |
| `GET /directory` | Técnico ou administrador |
| `GET /integrations`, `/integrations/runs`, `POST /integrations/{provider}/sync` | Administrador |
| `POST /agent/telemetry`, `/agent/inventory` | Token do próprio ativo |
| `POST /assets/{id}/remote-binding` | Administrador |
| `POST /assets/{id}/remote-sessions`, `/remote-sessions/{id}/launch`, `/remote-sessions/{id}/close` | Técnico responsável ou administrador; criação disponível aos técnicos |
| `GET /remote-sessions` | Técnico vê suas solicitações; administrador vê todas |
| `GET /audit` | Administrador |

Listagens aceitam `limit` e `offset`. Ativos também aceitam `kind`, `status` e `search`. Alertas aceitam `state`; diretório aceita `source`. Datas sem sufixo nas respostas representam UTC. `last_seen` significa última confirmação de comunicação; um usuário de diretório sincronizado não ganha acesso à aplicação.

## Agente Windows

Após cadastrar um PC ou servidor e gerar seu token, execute:

```powershell
powershell.exe -NoProfile -File scripts/windows-agent.ps1 -ApiUrl https://ti.empresa.com.br -TokenFile C:\CentralTI\agent.token
```

Agende esse comando no Agendador de Tarefas a cada cinco minutos, em conta com permissão de consulta CIM/WMI. Proteja o arquivo de token por ACL, permitindo leitura somente à conta do agente/SYSTEM e aos administradores. O script exige HTTPS válido, envia uma coleta e termina; não instala serviço, não executa comandos remotos e não inicia conexão de suporte. A rotação ou revogação do token entra em vigor imediatamente no servidor.

O inventário inclui hostname, serial, SO, fabricante, modelo, memória e CPU. A métrica de disco representa a maior ocupação entre os discos locais. O vínculo de responsável é atribuído pela equipe de TI. O agente não recebe permissões de usuário da API e não escolhe o ativo de destino no payload.

## Configurar integrações

Todas são somente leitura nos sistemas externos. Alterações locais de responsável e localização não são enviadas de volta ao provedor.

### Impressoras

Cadastre cada impressora com `kind=printer` e IP privado de gerenciamento e defina `PRINTER_SNMP_COMMUNITY`. O coletor usa UDP 161 com SNMP v2c e comunidade somente leitura. Restrinja essa comunicação à rede de gerenciamento. Credenciais SNMP v3 e descoberta automática por sub-rede ainda não estão implementadas.

O uptime usa `1.3.6.1.2.1.1.3.0`. Capacidade e nível usam os OIDs Printer-MIB `1.3.6.1.2.1.43.11.1.1.8.1.1` e `1.3.6.1.2.1.43.11.1.1.9.1.1`. Esses índices correspondem ao primeiro suprimento; a identificação e os índices variam por fabricante. O campo `toner_percent` deve ser homologado por modelo antes de usar seu alerta como indicação de toner. Valores desconhecidos/negativos são omitidos. Falhas em uma impressora preservam a coleta das demais e marcam o job como `partial`.

### UniFi

Defina `UNIFI_BASE_URL`, `UNIFI_API_KEY` e `UNIFI_SITE_ID`. A base deve terminar em `/proxy/network/integration/v1`, sem incluir `/sites`. Pode apontar à console local por HTTPS ou ao conector remoto com o identificador da console, conforme o exemplo em `.env.example`. O conector consulta `/sites/{siteId}/devices` com paginação e `X-API-Key`. Use a versão da aplicação Network que disponibiliza a API oficial e consulte os escopos/permissões suportados nela.

Use `INTEGRATION_CA_FILE` para uma CA privada confiável. A validação de certificado permanece habilitada. Documentação: [UniFi Network API](https://developer.ui.com/network/v10.6.102/getadopteddeviceoverviewpage).

### Google Admin

Habilite a Directory API, configure uma conta de serviço e autorize delegação no domínio para o escopo `https://www.googleapis.com/auth/admin.directory.user.readonly`. Defina `GOOGLE_SERVICE_ACCOUNT_FILE`, `GOOGLE_DELEGATED_ADMIN` e, se necessário, `GOOGLE_CUSTOMER`. No Docker, o caminho do arquivo deve ser `/app/secrets/arquivo.json`.

Este conector sincroniza usuários, nomes, e-mails e suspensão. Não implementa SSO, administração de licenças nem monitoramento de serviços Google. Documentação: [Directory API](https://developers.google.com/workspace/admin/directory/reference/rest) e [credenciais com delegação](https://developers.google.com/workspace/guides/create-credentials).

### Active Directory

Defina `AD_HOST` com o hostname presente no certificado do controlador, `AD_PORT` (636), `AD_BIND_DN`, `AD_PASSWORD` e `AD_BASE_DN`. Use uma conta de consulta com acesso somente ao diretório necessário. O servidor de coleta precisa alcançar o controlador e confiar na CA do certificado, configurável por `INTEGRATION_CA_FILE`.

A sincronização importa usuários de `objectCategory=person` e `objectClass=user`, identificados por `objectGUID`, e interpreta o bit de desativação de `userAccountControl`. Não altera o AD nem fornece login de domínio na aplicação. Referências: [TLS no ldap3](https://ldap3.readthedocs.io/en/latest/ssltls.html), [busca paginada](https://ldap3.readthedocs.io/en/latest/tutorial_searches.html).

### Cloudflare

Defina `CLOUDFLARE_API_TOKEN` com acesso de leitura às zonas pretendidas. O conector consulta somente `GET /client/v4/zones`. O estado da zona fica nos detalhes do ativo; o status de comunicação permanece `unknown`, pois uma zona ativa não comprova disponibilidade do site. Métricas de tráfego, DNS, Tunnel e Zero Trust não estão incluídas nesta versão. Referência: [List Zones](https://developers.cloudflare.com/api/resources/zones/methods/list/).

### Sincronização e saúde

Execute manualmente `POST /integrations/{provider}/sync` usando `cloudflare`, `unifi`, `google`, `ad` ou `printers`, ou mantenha um único worker em execução. A chamada manual aguarda a coleta terminar; configure timeout adequado no cliente/proxy. Evite rodar sincronizações simultâneas do mesmo provedor nesta versão. O histórico diferencia `success`, `partial` e `failed`; mensagens não expõem credenciais nem corpos de respostas externas.

Os registros são atualizados por provedor e identificador externo, sem duplicação em sincronizações sucessivas. Entradas que deixarem de ser retornadas pelo provedor são preservadas como último estado conhecido; consulte `synced_at` no diretório e o histórico de jobs. A remoção/reconciliação automática ainda não está implementada. Ativos monitorados que ficarem sem confirmação de comunicação passam a offline após `STALE_MINUTES` (15 por padrão). O inventário manual não gera alerta de offline até habilitar coleta. Limites de métricas são configuráveis no `.env`.

O worker consulta os provedores, avalia ausência de comunicação e remove métricas com mais de 90 dias e tokens de sessão expirados. A cadência é `POLL_SECONDS`, contado após o término do ciclo. Dimensione o intervalo de ausência acima do tempo total de coleta. Auditoria, alertas e histórico de jobs são preservados; um alerta por ativo/código guarda seu estado atual e a abertura mais recente.

## Suporte remoto

Configure `REMOTE_SUPPORT_URL_TEMPLATE=https://suporte.empresa.com.br/device/{device_id}` com a URL de seu portal já instalado. O administrador vincula o identificador do dispositivo com `POST /assets/{id}/remote-binding`. O técnico cria uma solicitação com motivo; para obter a URL, registra em `/remote-sessions/{id}/launch` uma `reference` de consentimento (por exemplo, número do chamado e confirmação do colaborador).

A solicitação pode ser aberta uma única vez, dentro de quinze minutos, pelo técnico que a criou ou por administrador. O registro de consentimento é uma declaração do técnico; a confirmação efetiva do usuário deve ser exigida pelo provedor. O backend gera um link para o portal, sem criar uma sessão autenticada no provedor ou transmitir tela/teclado. A expiração controla a solicitação local; não expira o link estático do portal. O encerramento local registra o fim do atendimento; a conexão deve ser encerrada no provedor. Autenticação, autorização, consentimento e gravação da conexão precisam estar configurados nesse serviço.

## Validação e operação

```powershell
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run alembic check
```

Os testes cobrem permissões, sessão/revogação, limitação de login, agentes isolados por ativo, ciclo dos alertas, suporte remoto, paginação, atualização idempotente, falhas parciais e proteção de credenciais nos resultados dos conectores. Não substituem testes nos serviços reais.

Para produção, configure origens explícitas em `CORS_ORIGINS` (JSON, por exemplo `["https://ti.empresa.com.br"]`), proxy HTTPS, backup do PostgreSQL e acesso privado à rede de gerenciamento. Credenciais ficam no ambiente ou em arquivos fora do Git. A API é de uma única organização; multiempresa, SSO/MFA, envio de notificações e alta disponibilidade do coletor ficam para uma próxima etapa.
