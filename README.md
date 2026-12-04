# GCP Security Posture Scanner (API Keys & Service Accounts) 🔍

Ferramenta open-source para auditoria de segurança (CSPM) e governança no Google Cloud Platform (GCP). O script varre organizações, listas de projetos ou projetos individuais, identifica vulnerabilidades em credenciais e classifica os níveis de risco em duas frentes fundamentais:

1. **API Keys mal configuradas**: Detecta chaves irrestritas ou excessivamente permissivas, com foco crítico na prevenção de vazamento e abuso de APIs de **Inteligência Artificial Generativa (Gemini API e Vertex AI)**.
2. **Service Accounts com privilégios excessivos**: Detecta contas de serviço com **Roles Primitivas (`Owner` / `Editor`)** e analisa a existência de **Chaves JSON de usuário (`USER_MANAGED`)** exportadas.

---

## 🎯 Por que esta ferramenta é necessária?

- **Risco em API Keys:** Chaves sem restrição de aplicação (IPs, referrers HTTP, apps móveis) podem ser extraídas e reutilizadas por atacantes. Em projetos com APIs de IA Generativa ativas (`generativelanguage.googleapis.com`, `aiplatform.googleapis.com`), uma chave desprotegida pode resultar em **custos exorbitantes em poucos minutos** e exfiltração de cotas.
- **Risco em Service Accounts:** Roles primitivas (`roles/owner` e `roles/editor`) concedem poderes amplos sobre o projeto. Se combinadas com **chaves JSON exportadas**, tornam-se credenciais estáticas de longo prazo que frequentemente vazam em repositórios Git, computadores locais ou logs de CI/CD.

---

## 🚦 Matriz de Classificação de Risco

### 1. API Keys

| Nível de Risco | Descrição | Cenário Identificado |
| :--- | :--- | :--- |
| **`1-CRÍTICO`** | **Irrestrita + IA Habilitada** | Chave sem restrição de aplicação (IP/HTTP/App) em projeto com APIs de IA ativas (Gemini / Vertex AI) e a chave permite chamadas a esses serviços. |
| **`2-ALTO`** | **Irrestrita sem IA** | Chave sem restrição de aplicação, com acesso a todas as APIs do projeto ou conjunto de APIs convencionais. |
| **`3-MÉDIO`** | **Restrição Parcial** | Chave possui restrição de aplicação (ex: HTTP Referrer), mas não possui restrição de APIs (`apiTargets` vazio) ou autoriza mais de 10 serviços. |
| **`4-BAIXO`** | **Restrita e Segura** | Chave possui restrição de aplicação E restrição estrita de APIs (< 10 serviços autorizados). |

### 2. Service Accounts & IAM

| Nível de Risco | Descrição | Cenário Identificado |
| :--- | :--- | :--- |
| **`1-CRÍTICO`** | **Role Primitiva + Chave JSON** | Service Account com `roles/owner` ou `roles/editor` E uma ou mais chaves JSON de usuário (`USER_MANAGED`) exportadas e ativas. |
| **`2-ALTO`** | **Role Primitiva sem Chave JSON** | Service Account (incluindo Default SAs do Compute/App Engine) com `roles/owner` ou `roles/editor` sem chave JSON. Risco de abuso via SSRF / privilégio excessivo. |
| **`3-MÉDIO`** | **Roles Granulares + Chave JSON** | Service Account com permissões de menor privilégio, porém com chave JSON exportada ativa (prática desaconselhada pelo CIS GCP Benchmark). |
| **`4-BAIXO`** | **Mínimo Privilégio sem Chave** | Service Account com papéis restritos e sem chaves JSON de usuário (utilizando Workload Identity ou tokens de curta duração). |

---

## 📋 Pré-requisitos de Ambiente

O script utiliza apenas ferramentas nativas do ecossistema Google Cloud e Linux:

1. **Google Cloud SDK (`gcloud`)** instalado e autenticado.
2. **Python 3** (usado nativamente para processamento JSON seguro sem dependências externas).
3. **Bash** e utilitários POSIX padrão (`grep`, `awk`, `sed`, `cut`, `tr`).
4. *(Opcional e Recomendado)*: Pode ser executado diretamente no **Google Cloud Shell**, onde todas as dependências já estão instaladas.

---

## ⚙️ APIs do Google Cloud Obrigatórias

> ### ⚠️ REGRA DE OURO DAS APIS
> As APIs abaixo **devem ser habilitadas no PROJETO EXECUTOR** (ou seja, o projeto configurado como ativo no seu terminal/Cloud SDK através de `gcloud config set project <PROJECT_ID>`).
> 
> O Cloud SDK utiliza o projeto local como *Quota Project* apenas para gerenciar o limite de requisições por minuto (rate limits / QPS da API), mesmo quando a varredura estiver inspecionando recursos de outros projetos ou de toda a organização.
> 
> 💡 **Custo Financeiro ZERO:** A execução deste script **não gera cobranças nem custos financeiros**. Todas as operações executadas são chamadas de leitura do plano de controle (*control plane*), que são gratuitas no GCP.

Para habilitá-las no projeto ativo, basta executar:

```bash
gcloud services enable \
  cloudresourcemanager.googleapis.com \
  cloudasset.googleapis.com \
  apikeys.googleapis.com \
  serviceusage.googleapis.com \
  iam.googleapis.com \
  cloudbilling.googleapis.com
```

### Detalhamento das APIs:
- **`cloudasset.googleapis.com` (Cloud Asset API)**: Obrigatória para buscas eficientes de recursos em larga escala na organização sem precisar iterar projeto por projeto via API tradicional.
- **`apikeys.googleapis.com` (API Keys API)**: Utilizada para inspecionar os detalhes, restrições e escopos de cada chave.
- **`iam.googleapis.com` (Identity and Access Management API)**: Utilizada para inspecionar Service Accounts e listar chaves geradas por usuários.
- **`serviceusage.googleapis.com` (Service Usage API)**: Utilizada para checar quais serviços e APIs de IA estão ativos no projeto inspecionado.
- **`cloudresourcemanager.googleapis.com` (Cloud Resource Manager API)**: Utilizada para mapeamento de projetos, hierarquia e políticas IAM.
- **`cloudbilling.googleapis.com` (Cloud Billing API)**: Utilizada para verificar se o projeto possui faturamento ativo (descartando projetos inativos para reduzir falsos positivos).

---

## 🔐 Permissões e Papéis IAM Necessários

> ### ⚠️ REGRA DE OURO DAS PERMISSÕES
> Enquanto as **APIs** são ativadas no projeto executor local, as **PERMISSÕES IAM** para varredura ampla devem ser concedidas **no nível da ORGANIZAÇÃO** (ou das Pastas raízes). Dessa forma, a identidade autenticada herda visibilidade sobre todos os projetos filhos.

### 1. Para Varredura em Nível de Organização (Modo Global ou Org ID)

A identidade (usuário ou Service Account) que executa o script precisa dos seguintes papéis atribuídos na **Organização**:

| Papel (Role IAM) | Nome do Papel | Finalidade |
| :--- | :--- | :--- |
| `roles/cloudasset.viewer` | **Cloud Asset Viewer** | Permite pesquisar chaves e recursos da organização via `gcloud asset search-all-resources`. |
| `roles/resourcemanager.organizationViewer` | **Organization Viewer** | Permite listar as organizações e resolver seus nomes. |
| `roles/browser` | **Browser** *(ou Viewer)* | Permite inspecionar a hierarquia de pastas e projetos. |
| `roles/iam.securityReviewer` | **Security Reviewer** | Permite ler políticas IAM de projetos e inspecionar Service Accounts e suas chaves de usuário. |
| `roles/serviceusage.apiKeysViewer` | **API Keys Viewer** | Permite listar e inspecionar restrições das chaves de API (`apikeys.keys.list`, `apikeys.keys.get`). |
| `roles/serviceusage.serviceUsageViewer` | **Service Usage Viewer** | Permite checar se as APIs de IA estão ativadas no projeto. |
| `roles/billing.viewer` | **Billing Account Viewer** | Permite checar se o projeto possui conta de faturamento ativa associada. |

> ### 💳 Por que a permissão `roles/billing.viewer` é essencial?
> O scanner filtra e audita **estritamente projetos com faturamento ativo** (`billingEnabled: True`).
> Em organizações do Google Workspace, o **Google Apps Script** cria automaticamente milhares de projetos "sombra" vazios (muitas vezes 3.000+ projetos) que não possuem faturamento e não representam risco de custo por consumo de IA.
> 
> **Atenção:** Se o usuário que executa a ferramenta **não** possuir a permissão `roles/billing.viewer` (ou `roles/viewer` nos projetos), a consulta de faturamento falhará e projetos ativos poderão ser ignorados pelo filtro. O script valida e avisa sobre essa visibilidade no **Pre-flight Check**.

> 💡 **Dica de Princípio do Menor Privilégio:** Todas as permissões acima são estritamente de **leitura (read-only)**. O script nunca altera nem exclui nenhum recurso no GCP.

### 2. Para Varredura em Projeto Único

Se você for rodar apenas contra um projeto específico (`./scan-apis.sh MEU_PROJETO`), basta possuir no projeto os papéis:
- `roles/iam.securityReviewer` (ou `roles/viewer`)
- `roles/serviceusage.apiKeysViewer`
- `roles/serviceusage.serviceUsageViewer`
- `roles/billing.viewer` (ou permissão `resourcemanager.projects.get`)

---

## 🛠️ Pre-flight Check e Auto-Recuperação (Self-Healing)

Antes de iniciar qualquer varredura, o script executa automaticamente um **Pre-flight Check** para garantir que o ambiente está pronto e funcional:

1. **Ferramentas Locais**: Valida a presença do `gcloud` e `python3`.
2. **Conta e Projeto Executor**: Identifica a conta ativa e o projeto configurado para cobrança de cota da API.
3. **Checagem de APIs**: Consulta quais APIs obrigatórias estão ativas no projeto executor. Se alguma estiver desativada (ex: `apikeys.googleapis.com` ou `cloudasset.googleapis.com`), o script **pergunta se você deseja ativá-las automaticamente agora**.
4. **Validação de Permissões IAM**: Testa se a identidade ativa possui permissão de leitura sobre o alvo (Projeto ou Organização). Se faltar permissão, ele **pergunta se deseja autoatribuir** a role recomendada (caso o usuário seja Administrador/Owner) ou exibe o comando exato para solicitar ao time de governança.

> 💡 **Dica para Pipelines e CI/CD**: Para pular a validação interativa em scripts automatizados, adicione a flag `--skip-preflight`:
> ```bash
> ./scan-apis.sh --skip-preflight meu-projeto-prod
> ```

---

## 🚀 Como Executar

### 1. Preparar a Autenticação e Projeto de Cota

```bash
# 1. Faça login na sua conta GCP
gcloud auth login

# 2. Defina o projeto onde as APIs foram habilitadas como projeto ativo
gcloud config set project <SEU_PROJETO_ADMIN>
```

### 2. Clonar o Repositório e Conceder Permissão

```bash
git clone https://github.com/leovmoraes/gcp-security-scan.git
cd gcp-security-scan
chmod +x scan-apis.sh
```

### 3. Modos de Execução

#### A) Modo Interativo (Menu Guiado)
Execute o script sem argumentos para abrir o assistente interativo:
```bash
./scan-apis.sh
```
Opções apresentadas:
1. **ORGANIZAÇÃO**: Digite o ID numérico da organização (ex: `123456789012`).
2. **PROJETO ÚNICO**: Digite o ID do projeto (ex: `meu-projeto-prod`).
3. **LISTA**: Digite o caminho de um arquivo `.csv`, `.json` ou `.txt`.
4. **TUDO (GLOBAL)**: Pressione `[ENTER]` para varrer todas as organizações às quais sua conta tem acesso.

#### B) Modo Linha de Comando (Direto / CI/CD)
Você pode passar o alvo diretamente como parâmetro:

```bash
# Varrer uma organização específica
./scan-apis.sh 123456789012

# Varrer um único projeto
./scan-apis.sh meu-projeto-prod

# Varrer uma lista de projetos via arquivo
./scan-apis.sh projetos.csv
```

---

## 📁 Formatos de Arquivo Suportados para Entrada

### CSV de Faturamento do GCP
O script suporta nativamente o arquivo CSV exportado do Cloud Billing. Ele lê automaticamente a **2ª coluna** (Project ID) e descarta cabeçalhos e totais entre colchetes (ex: `[Charges...]`):
```csv
Invoice ID,Project ID,Description,Cost
INV-1234,meu-projeto-app,Compute Engine,50.00
INV-1235,meu-projeto-dados,BigQuery,120.00
```

### Arquivo JSON
Array simples com os Project IDs:
```json
[
  "meu-projeto-dev",
  "meu-projeto-prod",
  "projeto-homolog"
]
```

---

## 📊 Relatórios de Saída (CSV e Dashboard HTML)

Ao final da execução, se forem encontrados riscos e você optar por salvar (`s`), o script gera automaticamente **dois relatórios** no diretório local atual:

### 1. 🌐 Dashboard HTML Interativo (Visualização no Navegador)
Um relatório standalone completo em HTML5/CSS3 moderno (tema escuro), sem dependências externas de internet, com:
- **Cards de Métricas (KPIs)**: Total de achados, riscos Críticos, Altos, Médios e Baixos.
- **Barra de Pesquisa em Tempo Real**: Filtre por nome de projeto, organização, e-mail de conta de serviço ou nome da chave.
- **Filtros Rápidos**: Selecione por Tipo de Recurso (`API Key` ou `Service Account`) e por Nível de Risco.
- **Acesso Imediato**: O terminal exibe um link `file://...` clicável para você abrir diretamente no navegador (Chrome, Edge, Firefox, Safari) e tenta abri-lo automaticamente caso esteja em ambiente com interface gráfica.

### 2. 📑 Relatório CSV Estruturado
Ideal para importação em ferramentas de auditoria, planilhas ou pipelines de dados, contendo as colunas:

```csv
ORGANIZATION,ORG_ID,PROJECT_ID,TIPO_RECURSO,NIVEL_RISCO,MOTIVO,RECURSO
Minha Empresa,123456789012,projeto-ia-prod,API_KEY,1-CRITICO,"Irrestrita App + IA Ativa e Permitida","gemini-integration-key"
Minha Empresa,123456789012,projeto-legado,SERVICE_ACCOUNT,2-ALTO,"Role Primitiva (roles/editor) sem Chave JSON","446175067090-compute@developer.gserviceaccount.com"
Minha Empresa,123456789012,projeto-dados,SERVICE_ACCOUNT,3-MEDIO,"Roles Especificas + 1 Chave(s) JSON","etl-runner@projeto-dados.iam.gserviceaccount.com"
```

Os arquivos são nomeados e salvos no formato:
- `relatorio_org_<ID>_<DATA>.html` / `.csv`
- `relatorio_projeto_<ID>_<DATA>.html` / `.csv`
- `relatorio_lista_<DATA>.html` / `.csv`
- `relatorio_global_<DATA>.html` / `.csv`

---

## 🔒 Privacidade e Segurança (Whitelabel)

- **Totalmente Local**: O processamento é realizado localmente no seu terminal via Python nativo. Nenhuma informação de chave, conta, projeto ou organização é enviada para servidores de terceiros.
- **Apenas Leitura**: Nenhuma operação de escrita, modificação ou remoção é executada no ambiente do GCP.
- **Custo Zero**: As consultas às APIs de administração e gerenciamento do Google Cloud são gratuitas e não geram encargos financeiros na fatura.

---

## 📄 Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.
