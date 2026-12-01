#!/bin/bash
# ==============================================================================
# GCP API Key Security Scanner
#
# Ferramenta para varredura e auditoria de postura de seguranca de API Keys no GCP.
# Analisa restricoes de aplicacao, restricoes de APIs e exposicao a servicos de IA.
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
    echo "🔍 GCP API KEY SECURITY SCANNER"
    echo "1. ORGANIZACAO: Digite o ID (apenas numeros)"
    echo "2. PROJETO UNICO: Digite o Project ID"
    echo "3. LISTA: Digite o caminho do arquivo (.csv, .json, .txt)"
    echo "4. TUDO (GLOBAL): Pressione [ENTER]"
    echo "--------------------------------------------------------"
    read -r -p "Escolha uma opcao: " INPUT
fi

DATA_ATUAL=$(date +%Y-%m-%d_%H-%M)
TEMP_REPORT="final_scan_tmp.csv"
echo "ORGANIZATION,ORG_ID,PROJECT_ID,NIVEL_RISCO,MOTIVO,KEY_NAME" > "$TEMP_REPORT"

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

    PID=$(gcloud projects describe "$RAW_PID" --format="value(projectId)" 2>/dev/null)
    [ -z "$PID" ] && PID="$RAW_PID"
    [[ $PID == sys-* ]] && return

    if [ "$ORG_NAME" == "N/A" ] || [ -z "$ORG_NUM" ]; then
        ORG_INFO=$(gcloud projects get-ancestors "$PID" --format="value(id,type)" 2>/dev/null | grep "organization" | head -n 1)
        ORG_NUM=$(echo "$ORG_INFO" | awk '{print $1}')
        [ -n "$ORG_NUM" ] && ORG_NAME=$(gcloud organizations describe "$ORG_NUM" --format="value(displayName)" 2>/dev/null || echo "N/A")
    fi

    BILLING=$(gcloud beta billing projects describe "$PID" --format="value(billingEnabled)" 2>/dev/null)
    [ "$BILLING" != "True" ] && return

    export AI_ENABLED_LIST=$(gcloud services list --enabled --project="$PID" \
        --filter="name:generativelanguage.googleapis.com OR name:aiplatform.googleapis.com OR name:cloudaicomputing.googleapis.com" \
        --format="value(config.name)" 2>/dev/null | tr '\n' ' ')

    KEYS_DATA=$(gcloud services api-keys list --project="$PID" --format="json" 2>/dev/null)
    [ -z "$KEYS_DATA" ] || [ "$KEYS_DATA" == "[]" ] && return

    RESULTS=$(echo "$KEYS_DATA" | python3 -c "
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

    if [ -n "$RESULTS" ]; then
        echo "📂 Projeto: $PID"
        echo "$RESULTS" | while IFS="|" read -r RISCO MOTIVO KNAME; do
            echo "    - Key: $KNAME -> $RISCO"
            echo "$ORG_NAME,$ORG_NUM,$PID,$RISCO,\"$MOTIVO\",\"$KNAME\"" >> "$TEMP_REPORT"
        done
    fi
}

# --- LOGICA DE DIRECIONAMENTO ---

if [ -z "$INPUT" ]; then
    echo "🌐 Iniciando Varredura Global..."
    FINAL_NAME="relatorio_global_${DATA_ATUAL}.csv"
    gcloud organizations list --format="value(displayName,name)" 2>/dev/null | sed 's|organizations/||' > orgs_tmp.txt
    while read -r ONAME OID; do
        [ -z "$OID" ] && continue
        echo "🏢 Org: $ONAME ($OID)"
        gcloud asset search-all-resources --scope="organizations/$OID" --asset-types=apikeys.googleapis.com/Key --format="value(project)" 2>/dev/null | sed 's|projects/||' | sort -u | while read -r p; do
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
    ORG_NAME=$(gcloud organizations describe "$INPUT" --format="value(displayName)" 2>/dev/null || echo "Org-$INPUT")
    FINAL_NAME="relatorio_org_${INPUT}_${DATA_ATUAL}.csv"
    echo "🏢 Iniciando Varredura na Org: $ORG_NAME ($INPUT)..."
    gcloud asset search-all-resources --scope="organizations/$INPUT" --asset-types=apikeys.googleapis.com/Key --format="value(project)" 2>/dev/null | sed 's|projects/||' | sort -u | while read -r p; do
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
    echo "✅ Concluido. Nenhuma chave de risco encontrada ou nenhuma chave existente."
    [ -f "$TEMP_REPORT" ] && rm -f "$TEMP_REPORT"
fi
