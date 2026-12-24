#!/usr/bin/env python3
"""Generates the break-glass / lockdown diagrams as a 3-page .drawio file.

Usage:
    python3 tools/gen_drawio.py --lang en    --out diagrams/en/breakglass-lockdown-aws.drawio    --html build/en
    python3 tools/gen_drawio.py --lang pt-BR --out diagrams/pt-BR/breakglass-lockdown-aws.drawio --html build/pt-BR
    python3 tools/gen_drawio.py --lang es    --out diagrams/es/breakglass-lockdown-aws.drawio    --html build/es

--html writes one HTML file per page (rendered by the diagrams.net viewer) so
tools/render_png.sh can screenshot them to PNG. Labels are written in Portuguese
and translated through tools/i18n_en.json (--lang en) and tools/i18n_es.json (--lang es).
"""
import argparse
import html
import json
import os

ap = argparse.ArgumentParser()
ap.add_argument("--lang", choices=["en", "pt-BR", "es"], default="en")
ap.add_argument("--out", required=True, help="path of the .drawio file to write")
ap.add_argument("--html", help="folder for per-page HTML files used to render PNGs")
ARGS = ap.parse_args()
HERE = os.path.dirname(os.path.abspath(__file__))
EN = json.load(open(os.path.join(HERE, "i18n_en.json"), encoding="utf-8"))
TABLE = {} if ARGS.lang == "pt-BR" else json.load(open(os.path.join(HERE, f"i18n_{ARGS.lang}.json"), encoding="utf-8"))
MISSING = set()


def T(label):
    """Translate a final (HTML) label for --lang en or es."""
    if ARGS.lang == "pt-BR" or not label:
        return label
    if label in TABLE:
        return TABLE[label]
    if label in EN or any(ord(ch) > 127 for ch in label):
        MISSING.add(label)
    return label

FONT = "fontFamily=Helvetica;"
COL = {
    "integ": "#E7157B", "sec": "#DD344C", "compute": "#ED7100", "db": "#C925D1",
    "storage": "#7AA116", "mgmt": "#E7157B", "analytics": "#8C4FFF", "net": "#8C4FFF",
    "cost": "#7AA116",
}


class Page:
    def __init__(self, name, pid, w, h):
        self.name, self.pid, self.w, self.h = name, pid, w, h
        self.cells = []
        self.n = 0

    def _id(self, prefix):
        self.n += 1
        return f"{self.pid}-{prefix}{self.n}"

    def add(self, xml):
        self.cells.append(xml)

    def vertex(self, label, x, y, w, h, style, cid=None):
        cid = cid or self._id("v")
        self.add(f'<mxCell id="{cid}" value="{html.escape(T(label), quote=True)}" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        return cid

    def icon(self, label, x, y, res, color, w=60, h=60, top=False):
        pos = "verticalLabelPosition=top;verticalAlign=bottom;" if top else "verticalLabelPosition=bottom;verticalAlign=top;"
        style = ("sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;"
                 f"fillColor={color};strokeColor=#ffffff;dashed=0;{pos}"
                 "align=center;html=1;fontSize=12;fontStyle=0;aspect=fixed;"
                 f"shape=mxgraph.aws4.resourceIcon;resIcon=mxgraph.aws4.{res};{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def shape_icon(self, label, x, y, shape, color, w=60, h=60):
        style = ("sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;"
                 f"fillColor={color};strokeColor=none;dashed=0;verticalLabelPosition=bottom;"
                 "verticalAlign=top;align=center;html=1;fontSize=12;fontStyle=0;aspect=fixed;"
                 f"pointerEvents=1;shape=mxgraph.aws4.{shape};{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def group(self, label, x, y, w, h, gricon, color, dashed=False):
        style = ("points=[[0,0],[0.25,0],[0.5,0],[0.75,0],[1,0],[1,0.25],[1,0.5],[1,0.75],[1,1],"
                 "[0.75,1],[0.5,1],[0.25,1],[0,1],[0,0.75],[0,0.5],[0,0.25]];outlineConnect=0;"
                 "gradientColor=none;html=1;whiteSpace=wrap;fontSize=13;fontStyle=1;container=0;"
                 "pointerEvents=0;collapsible=0;recursiveResize=0;shape=mxgraph.aws4.group;"
                 f"grIcon=mxgraph.aws4.{gricon};strokeColor={color};fillColor=none;verticalAlign=top;"
                 f"align=left;spacingLeft=30;fontColor={color};dashed={1 if dashed else 0};{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def box(self, label, x, y, w, h, fill="#FFFFFF", stroke="#545B64", font=12, bold=False,
            dashed=False, rounded=True, align="center", fontcolor="#232F3E", extra=""):
        style = (f"rounded={1 if rounded else 0};whiteSpace=wrap;html=1;fillColor={fill};"
                 f"strokeColor={stroke};fontSize={font};fontStyle={1 if bold else 0};"
                 f"dashed={1 if dashed else 0};align={align};verticalAlign=middle;"
                 f"fontColor={fontcolor};arcSize=8;spacing=8;{FONT}{extra}")
        return self.vertex(label, x, y, w, h, style)

    def text(self, label, x, y, w, h, font=12, bold=False, align="left", color="#232F3E"):
        style = (f"text;html=1;whiteSpace=wrap;fontSize={font};fontStyle={1 if bold else 0};"
                 f"align={align};verticalAlign=middle;fontColor={color};{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def container(self, title, x, y, w, h, color, fill):
        style = (f"swimlane;html=1;whiteSpace=wrap;startSize=34;fillColor={color};swimlaneFillColor={fill};"
                 f"strokeColor={color};fontColor=#FFFFFF;fontSize=14;fontStyle=1;rounded=1;arcSize=4;"
                 f"collapsible=0;container=0;{FONT}")
        return self.vertex(title, x, y, w, h, style)

    def diamond(self, label, x, y, w, h, fill="#FFF4E5", stroke="#ED7100"):
        style = (f"rhombus;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
                 f"fontSize=12;fontStyle=1;fontColor=#232F3E;{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def ellipse(self, label, x, y, w, h, fill="#232F3E"):
        style = (f"rounded=1;arcSize=50;whiteSpace=wrap;html=1;fillColor={fill};strokeColor=none;"
                 f"fontColor=#FFFFFF;fontSize=13;fontStyle=1;{FONT}")
        return self.vertex(label, x, y, w, h, style)

    def edge(self, src, dst, label="", points=None, exit=None, entry=None, both=False,
             dashed=False, color="#545B64", lpos=None):
        cid = self._id("e")
        style = ("edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=1;"
                 f"endArrow=block;endFill=1;strokeColor={color};strokeWidth=1.5;fontSize=11;"
                 "fontColor=#232F3E;labelBackgroundColor=#FFFFFF;jumpStyle=arc;jumpSize=10;"
                 f"dashed={1 if dashed else 0};{FONT}")
        if both:
            style += "startArrow=block;startFill=1;"
        if exit:
            style += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            style += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        lp = f'x="{lpos}" ' if lpos is not None else ""
        pts = ""
        if points:
            pts = '<Array as="points">' + "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points) + "</Array>"
        self.add(f'<mxCell id="{cid}" value="{html.escape(T(label), quote=True)}" style="{style}" edge="1" '
                 f'parent="1" source="{src}" target="{dst}"><mxGeometry {lp}relative="1" as="geometry">{pts}'
                 f'</mxGeometry></mxCell>')
        return cid

    def xml(self):
        body = "".join(self.cells)
        return (f'<diagram id="{self.pid}" name="{html.escape(T(self.name), quote=True)}">'
                f'<mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
                f'arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" '
                f'math="0" shadow="0" background="#FFFFFF"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
                f'{body}</root></mxGraphModel></diagram>')


def br(s):
    return s.replace("\n", "<br>")


# ---------------------------------------------------------------- page 1: architecture
def page_arquitetura():
    p = Page("1 · Arquitetura", "arq", 1860, 1150)
    p.text("<b>Break-glass e lockdown de contas AWS</b> · arquitetura de referência", 40, 20, 1300, 40, font=22)

    p.group("AWS Organizations", 240, 80, 1400, 1040, "group_aws_cloud_alt", "#232F3E")

    # Log Archive account
    p.group("Conta Log Archive", 270, 120, 380, 230, "group_account", "#CD2264")
    p.icon(br("Trail de organização\n(CloudTrail)"), 310, 165, "cloudtrail", COL["mgmt"])
    p.icon(br("VPC Flow Logs\n(S3)"), 430, 165, "s3", COL["storage"])
    p.icon("AWS Config", 550, 165, "config", COL["mgmt"])
    p.text("Recebe CloudTrail, Flow Logs e Config de todas as contas", 290, 300, 340, 30, font=11, color="#545B64")

    # Management account
    p.group("Conta de gerenciamento", 1230, 120, 380, 230, "group_account", "#CD2264")
    org_role = p.icon(br("OrgQuarantineRole"), 1280, 165, "identity_and_access_management", COL["sec"])
    org = p.icon(br("Organizations\nOUs, SCPs e\nroot centralizado"), 1450, 165, "organizations", COL["mgmt"])

    # Security account
    p.group("Conta de segurança (delegated admin)", 270, 390, 1340, 420, "group_account", "#CD2264")
    c = [310, 490, 670, 850, 1030, 1210, 1390]
    r = [430, 560, 690]
    gd = p.icon("GuardDuty", c[0], r[0], "guardduty", COL["sec"])
    sh = p.icon(br("Security Hub\nCSPM"), c[1], r[0], "security_hub", COL["sec"])
    eb = p.icon(br("EventBridge\nregra de findings"), c[2], r[0], "eventbridge", COL["integ"])
    sfn = p.icon(br("Step Functions\nLockdown"), c[3], r[0], "step_functions", COL["integ"], top=True)
    lam = p.icon(br("Lambda\nações de contenção"), c[4], r[0], "lambda", COL["compute"], top=True)
    sir = p.icon(br("Security Incident\nResponse"), c[5], r[0], "security_incident_response", COL["sec"])
    apr = p.icon(br("Aprovação\nAPI assinada (IAM)"), c[1], r[1], "api_gateway", COL["integ"])
    unl = p.icon(br("Step Functions\nUnlock"), c[4], r[1], "step_functions", COL["integ"])
    ddb = p.icon(br("DynamoDB\nestado original"), c[5], r[1], "dynamodb", COL["db"])
    p.icon(br("CloudTrail Lake\n/ Athena"), c[6], r[1], "athena", COL["analytics"])
    bg = p.icon(br("Role BreakGlass-IR\n(MFA, fora do IdP)"), c[1], r[2], "identity_and_access_management", COL["sec"])
    s3e = p.icon(br("S3 evidências\n(Object Lock)"), c[5], r[2], "s3", COL["storage"])
    p.icon("Cost Explorer", c[6], r[2], "cost_explorer", COL["cost"])

    # Workload accounts
    p.group("Contas de workload (OUs Prod e Dev)", 270, 850, 950, 250, "group_account", "#CD2264")
    p.box("", 290, 890, 570, 150, fill="none", stroke="#879196", dashed=True)
    p.text("Recursos contidos", 300, 892, 200, 20, font=11, bold=True, color="#545B64")
    rx, ry = 310, 925
    p.icon("EC2", rx, ry, "ec2", COL["compute"])
    p.icon(br("Usuários, roles\ne access keys"), rx + 115, ry, "identity_and_access_management", COL["sec"])
    p.icon(br("Buckets S3"), rx + 230, ry, "s3", COL["storage"])
    p.icon(br("Chaves KMS"), rx + 345, ry, "key_management_service", COL["sec"])
    p.shape_icon(br("Network ACL"), rx + 460, ry, "network_access_control_list", COL["net"])
    res_group_anchor = p.box("", 860, 955, 1, 1, fill="none", stroke="none")
    crole = p.icon(br("ContainmentRole"), 1120, 925, "identity_and_access_management", COL["sec"])
    p.text("Logs de todas as contas vão para a conta Log Archive", 300, 1060, 560, 24, font=11, color="#545B64")

    # Quarantine OU
    q = p.vertex("OU Quarantine (Nível 3)", 1250, 850, 360, 250,
                 "rounded=1;arcSize=4;whiteSpace=wrap;html=1;fillColor=#FDECEE;strokeColor=#DD344C;dashed=1;"
                 "verticalAlign=top;align=left;spacingLeft=12;spacingTop=6;fontSize=13;fontStyle=1;fontColor=#DD344C;"
                 + FONT)
    p.box("<b>SCP de quarentena</b><br>Deny * para todos os principals,<br>exceto BreakGlass-IR, a role de contenção<br>"
          "e as roles do Security Incident Response", 1265, 895, 330, 95, fill="#FFFFFF", stroke="#DD344C", font=12)
    p.box("Conta afetada", 1340, 1015, 180, 50, fill="#FFFFFF", stroke="#232F3E", font=12, bold=True)

    # External actors
    apv = p.shape_icon(br("Aprovadores\n(aviso via SNS)"), 110, 560, "users", "#232F3D")
    rsp = p.shape_icon(br("Responder\nde plantão"), 110, 690, "user", "#232F3D")
    p.box("IdP externo<br>(Okta / Entra ID)<br><i>ação manual</i>", 60, 900, 160, 80, dashed=True, font=12)
    cirt = p.shape_icon(br("Responders da AWS\n(CIRT)"), 1700, 430, "users", "#232F3D")

    # Edges
    p.edge(gd, sh, "findings")
    p.edge(sh, eb, "1 finding alto")
    p.edge(eb, sfn, "2 Nível 1")
    p.edge(apv, apr, "", both=True)
    p.edge(apr, sfn, "3 aprovação", points=[(865, 590)], exit=(1, 0.5), entry=(0.25, 1), both=True)
    p.edge(rsp, bg, "MFA")
    p.edge(bg, sfn, "2b disparo manual", points=[(895, 720)], exit=(1, 0.5), entry=(0.75, 1))
    p.edge(sfn, lam, "4")
    p.edge(lam, sir, "5 caso", lpos=0.6)
    p.edge(sir, cirt, "trabalham o caso", both=True)
    p.edge(lam, ddb, "", points=[(1150, 460), (1150, 590)], exit=(1, 0.5), entry=(0, 0.5))
    p.edge(lam, s3e, "", points=[(1150, 460), (1150, 720)], exit=(1, 0.5), entry=(0, 0.5))
    p.edge(lam, crole, "6 assume role (Níveis 1 e 2)", points=[(1150, 460)], exit=(1, 0.5), entry=(0.5, 0), lpos=0.63)
    p.edge(unl, lam, "reversão", exit=(0.5, 0), entry=(0.5, 1))
    p.edge(lam, org_role, "7 Nível 3", points=[(1150, 460), (1150, 195)], exit=(1, 0.5), entry=(0, 0.5), lpos=0.3)
    p.edge(org_role, org, "")
    p.edge(org, q, "move conta + SCP", points=[(1625, 195), (1625, 975)], exit=(1, 0.5), entry=(1, 0.5))
    p.edge(crole, res_group_anchor, "APIs diretas")
    return p


# ---------------------------------------------------------------- page 2: tiered flow
def page_fluxo():
    p = Page("2 · Fluxo por níveis", "flx", 1440, 1720)
    p.text("<b>Fluxo do break-glass</b> · execução por níveis", 40, 20, 1000, 40, font=22)
    X, W = 480, 400
    start = p.ellipse("Disparo: finding de alta severidade<br>ou break-glass manual", X, 80, W, 60, fill="#1B660F")
    reg = p.box("Registrar incidente no DynamoDB<br>ID, contas, regiões e nível pedido", X, 170, W, 54)

    # Tier 1
    n1 = p.container("Nível 1 · Preservar e diagnosticar · automático, em paralelo", 380, 255, 600, 300,
                     "#1B660F", "#F2F8F0")
    bw, bh = 270, 70
    lx, rx2 = 400, 690
    for (bx, by, t) in [
        (lx, 305, "Abrir caso no Security Incident Response com contas, horários, IPs e chaves"),
        (rx2, 305, "Checar StopLogging, DeleteTrail, PutEventSelectors, DeleteFlowLogs, DeleteDetector; GuardDuty em todas as regiões"),
        (lx, 390, "Evidências: snapshots EBS, policies IAM, configuração (AWS Config), event history"),
        (rx2, 390, "Credential report e last accessed das credenciais"),
        (lx, 475, "Cost Explorer por região e serviço desde o primeiro sinal"),
        (rx2, 475, "KMS: cancelar exclusões não pedidas e reativar as chaves"),
    ]:
        p.box(t, bx, by, bw, bh, stroke="#1B660F", font=12)

    resumo = p.box("Publicar resumo no caso e no canal de crise", X, 590, W, 50)
    d1 = p.diamond("Conter alvos?<br>(1 aprovação)", 530, 670, 300, 110)
    mon = p.box("Monitorar e investigar.<br>Novos findings repetem o Nível 1.", 60, 695, 260, 60, fill="#F2F3F3")
    p.box("Sem resposta no prazo, o pedido escala para o próximo aprovador. O fluxo nunca avança sozinho.",
          1060, 680, 330, 90, fill="#FFFBEA", stroke="#D6A700", dashed=True, align="left", font=12)

    # Tier 2
    n2 = p.container("Nível 2 · Conter alvos · 1 aprovação", 380, 815, 600, 300, "#ED7100", "#FFF6EE")
    p.box("1º · Capturar a memória (SSM) das instâncias afetadas antes de isolar", 400, 862, 560, 48,
          stroke="#ED7100", font=12, bold=True)
    for (bx, by, t) in [
        (lx, 925, "Isolar instâncias (security group sem regras) e bloquear acesso público dos buckets"),
        (rx2, 925, "Desativar access keys e anexar policy deny-all ao principal"),
        (lx, 1010, "Revogar as sessões ativas das roles usadas"),
        (rx2, 1010, "Network ACL deny na subnet afetada"),
    ]:
        p.box(t, bx, by, bw, bh + 5, stroke="#ED7100", font=12)
    p.box("Antes de cada mudança, o valor original vai para o DynamoDB, e a reversão usa esse registro.",
          1060, 900, 330, 90, fill="#FFFBEA", stroke="#D6A700", dashed=True, align="left", font=12)

    d2 = p.diamond("Atividade persiste ou o escopo<br>é a conta inteira?<br>(2 aprovações)", 510, 1145, 340, 130)
    inv = p.box("Investigar: AssumeRole entre contas, GetSecretValue, Macie nos buckets", 60, 1175, 260, 70,
                fill="#F2F3F3")

    # Tier 3
    n3 = p.container("Nível 3 · Lockdown da conta · 2 aprovações", 380, 1305, 600, 215, "#DD344C", "#FDECEE")
    for (bx, by, t) in [
        (lx, 1352, "Mover a conta para a OU Quarantine (SCP deny *, exceto IR e break-glass)"),
        (rx2, 1352, "Remoção opcional das credenciais de root (AssumeRoot); a SCP também vale para o root"),
        (lx, 1435, "Revogar as sessões de todas as roles da conta"),
        (rx2, 1435, "Gravar estado e horário de cada ação para a reversão"),
    ]:
        p.box(t, bx, by, bw, bh, stroke="#DD344C", font=12)
    p.box("A SCP não vale na conta de gerenciamento e não para o que já está rodando: a ACL do Nível 2 continua.",
          1060, 1360, 330, 100, fill="#FFFBEA", stroke="#D6A700", dashed=True, align="left", font=12)

    upd = p.box("Atualizar o caso e o canal de crise", X, 1550, W, 50)
    end = p.ellipse("Investigação e recuperação<br>(fora da automação)", X, 1630, W, 60)

    # Manual steps in parallel
    p.box("<b>Em paralelo, passos manuais</b><br><br>• Trocar a senha do root e conferir o MFA<br>"
          "• Desativar o usuário no IdP (Okta / Entra ID) e revogar sessões do IAM Identity Center<br>"
          "• Planejar a rotação de segredos com os donos das aplicações<br>"
          "• Comunicar liderança, clientes e reguladores<br>• Conduzir tudo por um canal fora de banda",
          1060, 255, 330, 190, fill="#F2F3F3", stroke="#545B64", align="left", font=12,
          extra="verticalAlign=top;")

    p.edge(start, reg)
    p.edge(reg, n1)
    p.edge(n1, resumo)
    p.edge(resumo, d1)
    p.edge(d1, mon, "não", exit=(0, 0.5), entry=(1, 0.5))
    p.edge(d1, n2, "sim", exit=(0.5, 1), entry=(0.5, 0))
    p.edge(n2, d2, exit=(0.5, 1), entry=(0.5, 0))
    p.edge(d2, inv, "não", exit=(0, 0.5), entry=(1, 0.5))
    p.edge(d2, n3, "sim", exit=(0.5, 1), entry=(0.5, 0))
    p.edge(n3, upd, exit=(0.5, 1), entry=(0.5, 0))
    p.edge(upd, end)
    return p


# ---------------------------------------------------------------- page 3: rollback
def page_reversao():
    p = Page("3 · Reversão", "rev", 1220, 1290)
    p.text("<b>Fluxo de reversão</b> · unlock em etapas", 40, 20, 1000, 40, font=22)
    X, W = 400, 400
    start = p.ellipse("Pedido de reversão: incidente encerrado<br>ou contenção indevida", X, 80, W, 60, fill="#1B660F")
    a2 = p.box("Duas aprovações<br>(segurança e dono do workload)", X, 170, W, 54)
    rd = p.box("Ler o estado original do incidente no DynamoDB", X, 255, W, 50)
    d = p.diamond("Pré-condições<br>atendidas?", 440, 335, 320, 130)
    p.box("<b>Pré-condições</b><br>• Causa raiz e porta de entrada conhecidas<br>• Backdoors removidos<br>"
          "• Período sem atividade das identidades e IPs do atacante<br>"
          "• Sem findings novos no GuardDuty e no IAM Access Analyzer",
          850, 330, 330, 140, fill="#FFFBEA", stroke="#D6A700", dashed=True, align="left", font=12)
    keep = p.box("Manter a contenção e seguir investigando", 60, 370, 260, 60, fill="#F2F3F3")

    cont = p.container("Retorno em etapas · aprovação entre etapas", 300, 500, 600, 470, "#232F3E", "#F7F8F8")
    steps = [
        "Etapa 1 · Reconstruir a partir de IaC e AMIs corrigidas; restaurar backup anterior ao primeiro sinal",
        "Etapa 2 · Devolver a conta à OU original (sai a SCP de quarentena)",
        "Etapa 3 · Restaurar security groups, network ACLs e acesso público dos buckets a partir do DynamoDB",
        "Etapa 4 · Tirar as policies deny-all; emitir credenciais novas e nunca reativar chaves antigas",
        "Etapa 5 · Apagar as chaves antigas depois de guardada a evidência",
    ]
    ids = []
    y = 550
    for s in steps:
        ids.append(p.box(s, 320, y, 560, 60, stroke="#232F3E", font=12))
        y += 82
    for i in range(len(ids) - 1):
        p.edge(ids[i], ids[i + 1])

    d2 = p.diamond("Nova atividade<br>suspeita?", 440, 1000, 320, 120)
    again = p.box("Novo disparo do lockdown", 850, 1030, 280, 60, fill="#FDECEE", stroke="#DD344C", bold=True)
    end = p.ellipse("Detecções mantidas, análise pós-incidente<br>(REL12-BP02) e tabletop", X, 1160, W, 70)

    p.edge(start, a2)
    p.edge(a2, rd)
    p.edge(rd, d)
    p.edge(d, keep, "não", exit=(0, 0.5), entry=(1, 0.5))
    p.edge(d, cont, "sim", exit=(0.5, 1), entry=(0.5, 0))
    p.edge(cont, d2, exit=(0.5, 1), entry=(0.5, 0))
    p.edge(d2, again, "sim", exit=(1, 0.5), entry=(0, 0.5))
    p.edge(d2, end, "não", exit=(0.5, 1), entry=(0.5, 0))
    return p


pages = [page_arquitetura(), page_fluxo(), page_reversao()]
mxfile = ('<mxfile host="Electron" agent="claude" version="24.7.17">' + "".join(pg.xml() for pg in pages) + "</mxfile>")
os.makedirs(os.path.dirname(os.path.abspath(ARGS.out)), exist_ok=True)
with open(ARGS.out, "w", encoding="utf-8") as f:
    f.write(mxfile)
if MISSING:
    raise SystemExit("untranslated labels:\n" + "\n".join(sorted(MISSING)))

sizes = {}
for i, pg in enumerate(pages):
    sizes[i + 1] = (pg.w, pg.h)
    if not ARGS.html:
        continue
    os.makedirs(ARGS.html, exist_ok=True)
    single = '<mxfile>' + pg.xml() + '</mxfile>'
    cfg = {"highlight": "none", "nav": False, "resize": False, "toolbar": "", "xml": single,
           "lightbox": False, "zoom": 1, "border": 0}
    page_html = ("<!DOCTYPE html><html><head><meta charset='utf-8'><style>html,body{margin:0;padding:0;"
                 "background:#fff}</style></head><body>"
                 f"<div class='mxgraph' style='width:{pg.w}px' data-mxgraph='{html.escape(json.dumps(cfg), quote=True)}'></div>"
                 "<script src='https://viewer.diagrams.net/js/viewer-static.min.js'></script></body></html>")
    path = os.path.join(ARGS.html, f"page{i + 1}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(page_html)
print(json.dumps(sizes))
