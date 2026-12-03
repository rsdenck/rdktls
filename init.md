# CRIAR O rdktls
- Post-Quantum TLS Discovery, Assessment & Automation
------------------------------------------------------
# Objetivo: tornar a avaliação e adoção de criptografia pós-quântica acessível, automatizada e reproduzível.
- Linguagem: Go
- Distribuição: binário independente
- Plataformas: Linux, Windows e macOS
- Integrações: OpenSSL, wolfSSL, NGINX, Apache HTTP Server
- Protocolos: TLS 1.2 e TLS 1.3
- PQC: ML-KEM, ML-DSA e grupos híbridos
------------------------------------------------------
# RDK Security Assessment Engine
- Native Go
- crypto/tls · crypto/x509
- OpenSSL: s_client · s_server · x509
- wolfSSL: wolfSSL · wolfCrypt · curl
- Server Discovery: NGINX · Apache httpd
# Post-Quantum TLS Manager
###########################################################
# CLI: rdktls --help
rdktls --help
# Saída proposta:
rdktls - Post-Quantum TLS Manager

Usage:
  rdktls [command] [options]

Commands:
  scan          Check TLS connections
  pqc           Test post-quantum TLS
  certificate   Inspect TLS certificates
  detect        Detect TLS environment
  server        Inspect or configure web servers
  engines       Inspect cryptographic engines
  version       Display version information
  help          Display help information

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls
  rdktls scan --domain example.com
  rdktls scan --domain example.com --port 443
  rdktls scan --domain example.com --servername example.com
  rdktls scan --domain example.com --engine openssl
  rdktls scan --domain example.com --engine wolfssl
  rdktls pqc --domain example.com --group X25519MLKEM768
  rdktls certificate --domain example.com
  rdktls detect
  rdktls server detect
  rdktls engines

Documentation:
  https://github.com/rsdenck/rdktlsrdktls - Post-Quantum TLS Manager

Usage:
  rdktls [command] [options]

Commands:
  scan          Check TLS connections
  pqc           Test post-quantum TLS
  certificate   Inspect TLS certificates
  detect        Detect TLS environment
  server        Inspect or configure web servers
  engines       Inspect cryptographic engines
  version       Display version information
  help          Display help information

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls
  rdktls scan --domain example.com
  rdktls scan --domain example.com --port 443
  rdktls scan --domain example.com --servername example.com
  rdktls scan --domain example.com --engine openssl
  rdktls scan --domain example.com --engine wolfssl
  rdktls pqc --domain example.com --group X25519MLKEM768
  rdktls certificate --domain example.com
  rdktls detect
  rdktls server detect
  rdktls engines

Documentation:
  https://github.com/rsdenck/rdktls

# Estrutura simplificada do projeto
rdktls/
├── cmd/
│   └── rdktls/
│       └── main.go
├── internal/
│   ├── app/
│   ├── cli/
│   ├── prompts/
│   ├── discovery/
│   ├── tls/
│   ├── pqc/
│   ├── engines/
│   │   ├── native/
│   │   ├── openssl/
│   │   └── wolfssl/
│   ├── certificates/
│   ├── servers/
│   │   ├── nginx/
│   │   └── apache/
│   └── config/
├── docs/
├── tests/
├── Makefile
├── go.mod
├── LICENSE
└── README.mdrdktls/
├── cmd/
│   └── rdktls/
│       └── main.go
├── internal/
│   ├── app/
│   ├── cli/
│   ├── prompts/
│   ├── discovery/
│   ├── tls/
│   ├── pqc/
│   ├── engines/
│   │   ├── native/
│   │   ├── openssl/
│   │   └── wolfssl/
│   ├── certificates/
│   ├── servers/
│   │   ├── nginx/
│   │   └── apache/
│   └── config/
├── docs/
├── tests/
├── Makefile
├── go.mod
├── LICENSE
└── README.md


# Minha decisão de UX
- Bubble Tea, sem BubbleZone
Sem interface gráfica.



Sem geração de relatórios.



Sem dependência obrigatória de OpenSSL.



Perguntas curtas, com valores padrão inteligentes.



Sempre aceitar argumentos diretos para automação.



Exibir resultados imediatamente após cada operação.



Suportar Ctrl+C e retornar ao menu quando apropriado.



Nunca modificar configurações sem autorização.
# cada pergunta -> respondida deve solicitar confirmação: (y/n)?
# OBRIGATORIAMENTE: LICENÇA MIT | OPEN SOURCE
- CRIAR O GIT ACTIONS COMPLETO - COM CI COMPLETO DE VERSÕES!
- PADRÃO DE SEGURANÇA: CAÇAR FALHAS NO SCRIPT -> NÃO PODE SER UM NOVO VETOR DE ATAQUE!
- DEFINIR O ESCOPO DE SEGURANÇA PARA O CI COMPLETO!
- VERSIONAR USANDO APENAS: rsdenck | identidade Git local configurada pelo mantenedor (sem expor e-mail pessoal no repo) -> gh - github cli!
