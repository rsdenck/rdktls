# RDkTLS Secure Engineering Policy
## Mandatory Security-First Development Standard

A partir deste momento, todo desenvolvimento no projeto `rdktls` deve seguir obrigatoriamente o princípio:

**CODE MUST NOT ONLY WORK. CODE MUST BE SECURE.**

O código não será considerado concluído apenas porque compila, executa ou apresenta o resultado esperado. Toda implementação deve demonstrar segurança técnica, previsibilidade, isolamento, integridade e comportamento adequado diante de entradas maliciosas, falhas operacionais e condições inesperadas.

Esta política é obrigatória para todo o repositório, incluindo código novo, código existente, refatorações, correções, testes, integrações, engines criptográficas, comandos CLI, configurações e automações.

---

## 1. Security-first como regra arquitetural

Antes de implementar qualquer funcionalidade:

1. Entenda a arquitetura existente.
2. Identifique os limites de confiança.
3. Identifique entradas controladas pelo usuário.
4. Identifique dados sensíveis.
5. Identifique operações privilegiadas.
6. Avalie os riscos de segurança.
7. Defina os controles necessários.
8. Implemente e teste a funcionalidade considerando cenários adversos.

Nunca implemente primeiro para adicionar segurança depois.

A segurança deve fazer parte do desenho original da funcionalidade.

## 2. Segurança obrigatória em funções

Toda função deve ser analisada individualmente.

Verificar obrigatoriamente:

- Responsabilidade única e escopo bem definido.
- Validação de parâmetros e argumentos.
- Tratamento seguro de valores nulos, vazios e inesperados.
- Limites de tamanho para entradas.
- Tratamento correto de erros.
- Ausência de exposição de dados sensíveis.
- Controle de permissões quando aplicável.
- Ausência de efeitos colaterais inesperados.
- Comportamento previsível diante de falhas.
- Proteção contra condições de corrida.
- Uso correto de context.Context em operações canceláveis.
- Timeouts para operações de rede e recursos externos.
- Liberação adequada de recursos.

Não utilizar funções genéricas excessivamente permissivas quando uma implementação com escopo restrito for possível.

Não ignorar erros.

Não utilizar `panic` como mecanismo normal de tratamento de erros.

Não retornar sucesso quando uma operação não foi concluída corretamente.

## 3. Segurança obrigatória em variáveis

Toda variável deve ser avaliada quanto à sua finalidade, visibilidade e ciclo de vida.

Requisitos:

- Utilizar nomes claros e semanticamente corretos.
- Restringir a visibilidade ao menor escopo possível.
- Evitar variáveis globais mutáveis.
- Evitar compartilhamento desnecessário de estado.
- Não armazenar credenciais em variáveis globais.
- Não armazenar segredos em logs.
- Não utilizar valores de entrada sem validação.
- Evitar conversões inseguras de tipos.
- Evitar shadowing que prejudique a análise do código.
- Inicializar estados de maneira previsível.
- Evitar reutilização indevida de buffers contendo dados sensíveis.
- Evitar cópias desnecessárias de segredos.
- Considerar concorrência no acesso a variáveis compartilhadas.

Variáveis, constantes e estruturas internas devem possuir a menor exposição possível.

## 4. Segurança obrigatória em escopo e encapsulamento

Aplicar o princípio do menor privilégio.

- Preferir identificadores não exportados quando não houver necessidade de exposição pública.
- Exportar somente APIs realmente necessárias.
- Restringir acesso a estruturas internas.
- Evitar estado global compartilhado.
- Separar responsabilidades entre pacotes.
- Evitar dependências circulares.
- Isolar engines criptográficas.
- Isolar operações de sistema operacional.
- Isolar acesso à rede e arquivos.
- Não permitir que uma integração opcional comprometa o funcionamento da engine nativa.

O escopo de cada componente deve ser limitado à responsabilidade que ele precisa executar.

## 5. Segurança específica para Go

Adotar práticas seguras do ecossistema Go:

- Executar `gofmt`, `go vet` e testes.
- Utilizar `errors.Is` e `errors.As` quando apropriado.
- Utilizar `context.Context` corretamente.
- Definir timeouts para conexões e operações externas.
- Evitar goroutines sem controle de ciclo de vida.
- Evitar data races.
- Utilizar mutexes e mecanismos de sincronização corretamente.
- Evitar `unsafe` sem justificativa técnica documentada.
- Evitar desserialização permissiva de estruturas não confiáveis.
- Limitar leitura de arquivos, respostas HTTP e fluxos de entrada.
- Validar caminhos de arquivos e prevenir path traversal.
- Evitar execução de comandos com argumentos concatenados.
- Preferir APIs estruturadas de execução de processos.
- Não utilizar shell quando uma chamada direta ao executável for suficiente.

Toda alteração relevante deve ser validada com:

`go test ./...`

`go test -race ./...`

`go vet ./...`

`govulncheck ./...`

A disponibilidade e o resultado de cada ferramenta devem ser registrados. Não afirmar que uma verificação passou se ela não foi executada.

## 6. Segurança criptográfica e pós-quântica

Como o rdktls é uma ferramenta de segurança TLS e criptografia pós-quântica, os requisitos criptográficos são especialmente rigorosos.

Obrigatório:

- Não implementar algoritmos criptográficos próprios.
- Não inventar primitivas criptográficas.
- Utilizar implementações confiáveis e compatíveis com os padrões aplicáveis.
- Verificar versões e capacidades reais das engines.
- Não confundir cipher suite, algoritmo de assinatura e grupo de troca de chaves.
- Não afirmar negociação PQC sem evidência do handshake real.
- Não confundir suporte local a um algoritmo com negociação efetiva.
- Não apresentar capacidades experimentais como suporte de produção.
- Validar certificados, cadeias e assinaturas conforme a política aplicável.
- Não desabilitar verificação TLS para contornar erros.
- Não reduzir automaticamente a segurança para obter compatibilidade.
- Não realizar downgrade silencioso.
- Não utilizar algoritmos ou parâmetros obsoletos sem justificativa e indicação explícita.

Diferenciar claramente:

1. KEM e troca de chaves.
2. TLS híbrido.
3. Assinaturas digitais.
4. Certificados.
5. PKI.
6. Autenticação.
7. Negociação efetivamente observada.

Toda conclusão criptográfica deve possuir evidência técnica verificável.

## 7. Proteção de segredos e credenciais

Tratar como dados sensíveis:

- Senhas.
- Tokens.
- API keys.
- Private keys.
- Certificados com material privado.
- Credenciais de engines.
- Segredos de integrações.
- Dados de autenticação.
- Configurações que permitam acesso privilegiado.

Regras:

- Nunca inserir segredos no código-fonte.
- Nunca inserir segredos em logs.
- Nunca incluir segredos em mensagens de erro.
- Nunca imprimir private keys.
- Nunca persistir credenciais em texto puro sem uma justificativa arquitetural e controles adequados.
- Não incluir segredos em argumentos de processos quando puderem ser expostos.
- Utilizar mecanismos seguros de armazenamento e acesso.
- Restringir permissões de arquivos sensíveis.
- Mascarar valores sensíveis na saída do CLI.

## 8. Segurança de rede e TLS

Toda comunicação externa deve considerar:

- Validação de certificados.
- Verificação de hostname.
- SNI correto.
- Timeouts.
- Limites de resposta.
- Controle de redirecionamentos.
- Proteção contra SSRF.
- Restrições de protocolos e destinos.
- Tratamento seguro de DNS.
- Proteção contra resolução de endereços internos não autorizados.
- Controle de conexões e recursos.
- Tratamento de erros de handshake.

O comando de scan deve operar dentro do escopo autorizado pelo usuário.

Não permitir que parâmetros de domínio, endereço, porta ou configuração sejam utilizados para acessar destinos não autorizados por meio de comportamento inesperado.

## 9. Segurança de arquivos e configurações

Qualquer funcionalidade que leia, gere ou altere arquivos deve:

- Validar caminhos.
- Evitar path traversal.
- Restringir permissões.
- Evitar sobrescrita silenciosa.
- Criar backups antes de alterações destrutivas.
- Validar configurações antes de aplicá-las.
- Não seguir links simbólicos de forma insegura.
- Evitar gravações parciais.
- Utilizar escrita atômica quando apropriado.
- Preservar configurações preexistentes.
- Exigir autorização explícita para alterações operacionais.

Nenhuma integração deve modificar configurações de servidores automaticamente sem autorização explícita.

## 10. Segurança de dependências e supply chain

Auditar continuamente:

- Dependências diretas.
- Dependências transitivas.
- Versões vulneráveis.
- Dependências abandonadas.
- Licenças.
- Integridade dos módulos.
- Origem dos binários.
- Scripts de instalação.
- Workflows de CI/CD.

Não atualizar dependências cegamente.

Avaliar compatibilidade, vulnerabilidades e impacto arquitetural antes de alterações.

Não executar scripts remotos diretamente sem validação e justificativa.

## 11. Testes de segurança obrigatórios

Toda funcionalidade deve possuir testes positivos, negativos e adversariais.

Considerar:

- Entradas vazias.
- Entradas excessivamente grandes.
- Caracteres especiais.
- Dados malformados.
- Valores inesperados.
- Arquivos inválidos.
- Permissões insuficientes.
- Falhas de rede.
- Timeouts.
- Certificados inválidos.
- Hostnames incorretos.
- Handshakes interrompidos.
- Engines indisponíveis.
- Dependências ausentes.
- Concorrência.
- Tentativas de path traversal.
- Tentativas de injeção de argumentos.
- Falhas de validação criptográfica.

Criar fuzz tests para parsers, estruturas de entrada e componentes adequados.

Utilizar testes determinísticos e ambientes controlados. Não depender obrigatoriamente de serviços públicos para executar a suíte principal.

## 12. Auditoria de segurança do código existente

Não assumir que o código existente é seguro apenas porque funciona.

Revisar o repositório inteiro, identificando:

- Funções inseguras.
- Variáveis com escopo excessivo.
- Estado global mutável.
- Exposição indevida de dados.
- Tratamento incorreto de erros.
- Operações sem timeout.
- Problemas de concorrência.
- Uso inseguro de arquivos.
- Execução insegura de processos.
- Validação insuficiente de entradas.
- Configurações TLS inseguras.
- Uso incorreto de primitivas criptográficas.
- Dependências vulneráveis.
- Falhas na cadeia de supply chain.

Classificar os achados por criticidade:

- Critical
- High
- Medium
- Low
- Informational

Corrigir vulnerabilidades críticas e altas antes de implementar funcionalidades que dependam dos componentes afetados.

Não ocultar vulnerabilidades para fazer os testes passarem.

## 13. Segurança no CI/CD

O pipeline deve incorporar verificações de segurança:

- Formatação.
- Compilação.
- Testes unitários.
- Testes de integração.
- Testes com race detector.
- Static analysis.
- Vulnerability scanning.
- Dependency verification.
- Fuzz testing apropriado.
- Secret scanning.
- Verificação de permissões dos workflows.
- Integridade dos artefatos.
- Checksums dos binários.

Utilizar permissões mínimas nos workflows.

Não disponibilizar tokens ou credenciais desnecessariamente.

Não publicar releases se verificações obrigatórias falharem.

## 14. Critério obrigatório de conclusão

Uma funcionalidade somente poderá ser considerada concluída quando:

1. Funcionar conforme os requisitos.
2. Possuir validação adequada de entradas.
3. Possuir escopo e encapsulamento apropriados.
4. Tratar erros corretamente.
5. Não apresentar vulnerabilidades conhecidas sem tratamento.
6. Possuir testes positivos e negativos.
7. Passar pelas verificações aplicáveis.
8. Não expor segredos ou dados sensíveis.
9. Não comprometer funcionalidades existentes.
10. Possuir documentação coerente com a implementação.

Se não for possível garantir um requisito, documentar explicitamente a limitação e impedir que a funcionalidade seja apresentada como segura ou pronta para produção.

## 15. Comportamento obrigatório do OpenCode

Antes de qualquer implementação:

- Ler `ROADMAP.md`.
- Ler `ARCHITECTURE.md`.
- Ler esta política.
- Inspecionar o código relacionado.
- Identificar riscos e dependências.
- Definir critérios de aceitação funcional e de segurança.

Durante a implementação:

- Aplicar Secure by Design.
- Aplicar Least Privilege.
- Aplicar Defense in Depth.
- Aplicar Fail Secure.
- Aplicar Secure Defaults.
- Evitar abstrações desnecessárias.
- Preservar compatibilidade.
- Criar testes de segurança.
- Revisar o próprio código antes de concluir.

Após a implementação:

- Executar verificações funcionais.
- Executar verificações de segurança.
- Revisar escopo, funções e variáveis.
- Revisar dependências.
- Verificar regressões.
- Atualizar documentação.
- Atualizar o roadmap.

Não declarar uma tarefa concluída apenas porque o código compila.

Não inventar resultados de testes.

Não ignorar vulnerabilidades conhecidas.

Não reduzir controles de segurança para facilitar a implementação.

---

## Princípio final

**No rdktls, funcionar é obrigatório. Ser seguro também.**

Código que funciona, mas não possui segurança adequada, não está concluído.

Código que compila, mas não trata corretamente entradas maliciosas, não está concluído.

Código que negocia PQC, mas não consegue demonstrar tecnicamente essa negociação, não está concluído.

Código que executa uma alteração operacional sem validação e autorização adequadas, não está concluído.

A prioridade é construir uma ferramenta confiável, auditável, previsível e segura, não apenas uma ferramenta que demonstra funcionalidades.

Esta política deve ser aplicada a todo o projeto, sem exceções implícitas.
