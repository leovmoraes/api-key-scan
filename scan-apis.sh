#!/bin/bash
# ==============================================================================
# GCP Security Posture Scanner (API Keys & Service Accounts)
#
# Ferramenta para varredura e auditoria de postura de seguranca no GCP:
# 1. API Keys: restricoes de aplicacao, de APIs e exposicao a servicos de IA Generativa.
# 2. Service Accounts: roles primitivas (Owner/Editor) e chaves JSON de usuario.
# ==============================================================================

set -o pipefail

show_help() {
    cat << EOF
Uso: $(basename "$0") [OPCAO / ALVO]

Opcoes e Alvos:
  <ORG_ID>            ID numerico da Organizacao para varredura completa via Cloud Asset
  <PROJECT_ID>        ID de um projeto GCP unico para varredura individual
  <ARQUIVO>           Caminho para arquivo (.csv, .json, .txt) contendo lista de projetos
  -h, --help          Exibe esta mensagem de ajuda

Sem argumentos:
  Inicia o assistente interativo no terminal.
EOF
}

# Tratamento de argumentos CLI
if [[ "$1" == "-h" || "$1" == "--help" ]]; then
    show_help
    exit 0
fi

INPUT="$1"

if [ -z "$INPUT" ]; then
    echo "--------------------------------------------------------"
    echo "🔍 GCP SECURITY POSTURE SCANNER (API KEYS & SERVICE ACCOUNTS)"
    echo "1. ORGANIZACAO: Digite o ID (apenas numeros)"
    echo "2. PROJETO UNICO: Digite o Project ID"
    echo "3. LISTA: Digite o caminho do arquivo (.csv, .json, .txt)"
    echo "4. TUDO (GLOBAL): Pressione [ENTER]"
    echo "--------------------------------------------------------"
    read -r -p "Escolha uma opcao: " INPUT
fi

DATA_ATUAL=$(date +%Y-%m-%d_%H-%M)
TEMP_REPORT="final_scan_tmp.csv"
echo "ORGANIZATION,ORG_ID,PROJECT_ID,TIPO_RECURSO,NIVEL_RISCO,MOTIVO,RECURSO" > "$TEMP_REPORT"

scan_project() {
    local RAW_PID="$1"
    local ORG_NAME="${2:-N/A}"
    local ORG_NUM="$3"

    # Limpeza de caracteres especiais, aspas, espacos e quebras de linha
    RAW_PID=$(echo "$RAW_PID" | tr -d '"' | tr -d ' ' | tr -d '\r')
    
    # Se o ID for vazio ou contiver colchetes (ex: [Charges...]), ignora
    if [ -z "$RAW_PID" ] || [[ "$RAW_PID" == *"["* ]]; then
        return
    fi

    PID=$(gcloud projects describe "$RAW_PID" --format="value(projectId)" --quiet 2>/dev/null)
    [ -z "$PID" ] && PID="$RAW_PID"
    [[ $PID == sys-* ]] && return

    if [ "$ORG_NAME" == "N/A" ] || [ -z "$ORG_NUM" ]; then
        ORG_INFO=$(gcloud projects get-ancestors "$PID" --format="value(id,type)" --quiet 2>/dev/null | grep "organization" | head -n 1)
        ORG_NUM=$(echo "$ORG_INFO" | awk '{print $1}')
        [ -n "$ORG_NUM" ] && ORG_NAME=$(gcloud organizations describe "$ORG_NUM" --format="value(displayName)" --quiet 2>/dev/null || echo "N/A")
    fi

    BILLING=$(gcloud beta billing projects describe "$PID" --format="value(billingEnabled)" --quiet 2>/dev/null)
    [ "$BILLING" != "True" ] && return

    # --- 1. SCAN DE API KEYS ---
    export AI_ENABLED_LIST=$(gcloud services list --enabled --project="$PID" \
        --filter="name:generativelanguage.googleapis.com OR name:aiplatform.googleapis.com OR name:cloudaicomputing.googleapis.com" \
        --format="value(config.name)" --quiet 2>/dev/null | tr '\n' ' ')

    KEYS_DATA=$(gcloud services api-keys list --project="$PID" --format="json" --quiet 2>/dev/null)
    
    API_RESULTS=""
    if [ -n "$KEYS_DATA" ] && [ "$KEYS_DATA" != "[]" ]; then
        API_RESULTS=$(echo "$KEYS_DATA" | python3 -c "
import json, sys, os
try:
    keys = json.load(sys.stdin)
    ai_list = os.environ.get('AI_ENABLED_LIST', '')
    ai_active = len(ai_list.strip()) > 0
    for k in keys:
        if k.get('deleteTime'): continue
        restr = k.get('restrictions', {})
        has_app = any(x in restr for x in ['browserKeyRestrictions', 'serverKeyRestrictions', 'androidKeyRestrictions', 'iosKeyRestrictions'])
        targets = restr.get('apiTargets', [])
        is_unr = len(targets) == 0
        allows_ai = is_unr or any(any(w in t.get('service', '').lower() for w in ['ai', 'generative', 'language']) for t in targets)
        risco = '4-BAIXO'; motivo = 'Restrita App + APIs Limitadas (<10)'
        if not has_app:
            if ai_active and allows_ai:
                risco = '1-CRITICO'; motivo = 'Irrestrita App + IA Ativa e Permitida'
            else:
                risco = '2-ALTO'; motivo = f'Irrestrita App + {len(targets) if targets else \"Todas\"} APIs (Sem IA)'
        elif is_unr or len(targets) > 10:
            risco = '3-MEDIO'; motivo = 'Restrita App + Muitas APIs ou Sem restricao de servico'
        print(f'{risco}|{motivo}|{k.get(\"displayName\", \"Sem Nome\")}')
except Exception:
    pass
")
    fi

    # --- 2. SCAN DE SERVICE ACCOUNTS ---
    SA_RESULTS=$(python3 -c "
import subprocess, json

pid = '$PID'
primitive_roles = {'roles/owner', 'roles/editor'}

iam_out = subprocess.run(['gcloud', 'projects', 'get-iam-policy', pid, '--format=json', '--quiet'], capture_output=True, text=True)
iam_policy = json.loads(iam_out.stdout) if iam_out.returncode == 0 else {}

sa_roles = {}
for b in iam_policy.get('bindings', []):
    role = b.get('role', '')
    for m in b.get('members', []):
        if m.startswith('serviceAccount:'):
            sa_email = m.split('serviceAccount:')[1]
            sa_roles.setdefault(sa_email, set()).add(role)

sa_out = subprocess.run(['gcloud', 'iam', 'service-accounts', 'list', f'--project={pid}', '--format=json', '--quiet'], capture_output=True, text=True)
local_sas = json.loads(sa_out.stdout) if sa_out.returncode == 0 else []

sa_findings = []

for sa in local_sas:
    email = sa.get('email')
    roles = sa_roles.get(email, set())
    has_primitive = any(r in primitive_roles for r in roles)
    
    keys_out = subprocess.run(['gcloud', 'iam', 'service-accounts', 'keys', 'list', f'--iam-account={email}', '--managed-by=user', f'--project={pid}', '--format=json', '--quiet'], capture_output=True, text=True)
    user_keys = json.loads(keys_out.stdout) if keys_out.returncode == 0 else []
    key_count = len(user_keys)
    
    if has_primitive and key_count > 0:
        risco = '1-CRITICO'
        motivo = f'Role Primitiva ({', '.join(sorted(roles & primitive_roles))}) + {key_count} Chave(s) JSON'
        sa_findings.append((risco, motivo, email))
    elif has_primitive and key_count == 0:
        risco = '2-ALTO'
        motivo = f'Role Primitiva ({', '.join(sorted(roles & primitive_roles))}) sem Chave JSON'
        sa_findings.append((risco, motivo, email))
    elif key_count > 0:
        risco = '3-MEDIO'
        motivo = f'Roles Especificas + {key_count} Chave(s) JSON'
        sa_findings.append((risco, motivo, email))

for email, roles in sa_roles.items():
    if not any(s.get('email') == email for s in local_sas):
        if any(r in primitive_roles for r in roles):
            risco = '2-ALTO'
            motivo = f'Role Primitiva ({', '.join(sorted(roles & primitive_roles))}) [Conta Externa]'
            sa_findings.append((risco, motivo, email))

for f in sa_findings:
    print(f'{f[0]}|{f[1]}|{f[2]}')
" 2>/dev/null)

    # --- 3. REGISTRO DOS ACHADOS ---
    if [ -n "$API_RESULTS" ] || [ -n "$SA_RESULTS" ]; then
        echo "📂 Projeto: $PID"
        if [ -n "$API_RESULTS" ]; then
            echo "$API_RESULTS" | while IFS="|" read -r RISCO MOTIVO KNAME; do
                [ -z "$RISCO" ] && continue
                echo "    🔑 [API KEY] $KNAME -> $RISCO"
                echo "$ORG_NAME,$ORG_NUM,$PID,API_KEY,$RISCO,\"$MOTIVO\",\"$KNAME\"" >> "$TEMP_REPORT"
            done
        fi
        if [ -n "$SA_RESULTS" ]; then
            echo "$SA_RESULTS" | while IFS="|" read -r RISCO MOTIVO SA_EMAIL; do
                [ -z "$RISCO" ] && continue
                echo "    🤖 [SERVICE ACCOUNT] $SA_EMAIL -> $RISCO"
                echo "$ORG_NAME,$ORG_NUM,$PID,SERVICE_ACCOUNT,$RISCO,\"$MOTIVO\",\"$SA_EMAIL\"" >> "$TEMP_REPORT"
            done
        fi
    fi
}

# --- LOGICA DE DIRECIONAMENTO ---

if [ -z "$INPUT" ]; then
    echo "🌐 Iniciando Varredura Global..."
    FINAL_NAME="relatorio_global_${DATA_ATUAL}.csv"
    gcloud organizations list --format="value(displayName,name)" --quiet 2>/dev/null | sed 's|organizations/||' > orgs_tmp.txt
    while read -r ONAME OID; do
        [ -z "$OID" ] && continue
        echo "🏢 Org: $ONAME ($OID)"
        
        PROJECT_LIST=$(gcloud asset search-all-resources --scope="organizations/$OID" --asset-types="apikeys.googleapis.com/Key,iam.googleapis.com/ServiceAccountKey" --format="value(project)" --quiet 2>/dev/null | sed 's|projects/||' | sort -u)
        if [ -z "$PROJECT_LIST" ]; then
            PROJECT_LIST=$(gcloud projects list --filter="parent.id=$OID" --format="value(projectId)" --quiet 2>/dev/null)
        fi

        for p in $PROJECT_LIST; do
            scan_project "$p" "$ONAME" "$OID"
        done
    done < orgs_tmp.txt
    rm -f orgs_tmp.txt

elif [ -f "$INPUT" ]; then
    echo "📄 Arquivo detectado ($INPUT). Analisando lista..."
    FINAL_NAME="relatorio_lista_${DATA_ATUAL}.csv"
    
    if [[ "$INPUT" == *.json ]]; then
        PROJECT_LIST=$(python3 -c "import json, sys; data=json.load(open(sys.argv[1])); print('\n'.join(data) if isinstance(data, list) else '')" "$INPUT")
    else
        # Pula cabecalho, pega 2a coluna (Project ID), remove linhas com [ e linhas vazias
        PROJECT_LIST=$(tail -n +2 "$INPUT" | cut -d',' -f2 | grep -v "\[" | sed '/^$/d')
    fi

    for p in $PROJECT_LIST; do
        scan_project "$p"
    done

elif [[ "$INPUT" =~ ^[0-9]+$ ]]; then
    ORG_NAME=$(gcloud organizations describe "$INPUT" --format="value(displayName)" --quiet 2>/dev/null || echo "Org-$INPUT")
    FINAL_NAME="relatorio_org_${INPUT}_${DATA_ATUAL}.csv"
    echo "🏢 Iniciando Varredura na Org: $ORG_NAME ($INPUT)..."
    
    PROJECT_LIST=$(gcloud asset search-all-resources --scope="organizations/$INPUT" --asset-types="apikeys.googleapis.com/Key,iam.googleapis.com/ServiceAccountKey" --format="value(project)" --quiet 2>/dev/null | sed 's|projects/||' | sort -u)
    if [ -z "$PROJECT_LIST" ]; then
        PROJECT_LIST=$(gcloud projects list --filter="parent.id=$INPUT" --format="value(projectId)" --quiet 2>/dev/null)
    fi

    for p in $PROJECT_LIST; do
        scan_project "$p" "$ORG_NAME" "$INPUT"
    done

else
    FINAL_NAME="relatorio_projeto_${INPUT}_${DATA_ATUAL}.csv"
    echo "🔍 Analisando projeto unico: $INPUT..."
    scan_project "$INPUT" "N/A" ""
fi

# --- FINALIZACAO ---
echo "--------------------------------------------------------"
if [ -f "$TEMP_REPORT" ] && [ $(wc -l < "$TEMP_REPORT") -gt 1 ]; then
    COUNT=$(($(wc -l < "$TEMP_REPORT") - 1))
    echo "🎯 Scan Finalizado! Achados: $COUNT"
    
    if [ -t 0 ]; then
        read -r -p "❓ Deseja salvar o relatorio CSV final? (s/n): " DECISION
    else
        DECISION="s"
    fi

    if [[ "$DECISION" =~ ^[sSyY]$ ]]; then
        mv "$TEMP_REPORT" "$FINAL_NAME"
        echo "📂 Relatorio salvo com sucesso: $FINAL_NAME"
    else
        rm -f "$TEMP_REPORT"
        echo "🗑️ Relatorio descartado."
    fi
else
    echo "✅ Concluido. Nenhuma chave ou conta de servico de risco encontrada."
    [ -f "$TEMP_REPORT" ] && rm -f "$TEMP_REPORT"
fi
