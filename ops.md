# MISSÃO: AUDITORIA COMPLETA, CORREÇÃO DE BUGS, CI/CD E RELEASE

## Projeto

- Repository: `rsdenck/rdktls`
- GitHub: `https://github.com/rsdenck/rdktls`
- GitHub Owner: `rsdenck`
- GitHub CLI: `gh`
- Release tag: `rdktls_beta_001`
- Release title: `rdktls Beta 001`
- Release type: Pre-release
- Objective: Auditar, corrigir, testar, validar e publicar uma versão beta funcional e consistente.

Você está autorizado a trabalhar diretamente no repositório utilizando o GitHub CLI já autenticado nesta máquina.

Esta é uma tarefa de engenharia de software completa. Não se limite a analisar ou sugerir mudanças. Inspecione o código, identifique problemas reais, implemente correções, execute testes e prepare a release.

---

# 1. REGRAS OBRIGATÓRIAS

## 1.1 Identidade GitHub

Utilize exclusivamente a conta GitHub:

`rsdenck`

Antes de qualquer operação:

```bash
gh auth status
gh api user --jq '.login'
```

Confirme que o usuário autenticado é exatamente `rsdenck`.

Configure e verifique a identidade Git local:

```bash
git config user.name "rsdenck"
```

O endereço de e-mail deve ser obtido de uma configuração já existente e autorizada do usuário. Não invente endereços.

Verifique:

```bash
git config user.name
git config user.email
```

Regras:

- Nunca utilizar outra conta GitHub.
- Nunca executar operações com credenciais de outro usuário.
- Nunca tentar contornar permissões ou proteções do GitHub.
- Nunca alterar a identidade para simular outro colaborador.
- Não utilizar tokens encontrados em arquivos do projeto.
- Não imprimir tokens, senhas ou credenciais.
- Não sobrescrever configurações globais do Git sem necessidade.
- Não alterar o usuário autenticado durante a execução.

Se a conta não for `rsdenck`, interrompa as operações remotas e informe o problema.

## 1.2 Segurança operacional

Antes de alterar qualquer arquivo:

```bash
pwd
git status --short
git branch --show-current
git remote -v
git log -5 --oneline
```

Verifique se existem alterações locais não commitadas.

Nunca descarte alterações preexistentes do proprietário do repositório.

Não executar:

```bash
git reset --hard
git clean -fd
git push --force
git checkout .
```

Não sobrescrever arquivos sem analisar seu conteúdo atual.

Não remover funcionalidades apenas para fazer os testes passarem.

Não desabilitar testes, linters, verificações de segurança ou validações para conseguir uma aprovação artificial.

Não publicar uma release com falhas conhecidas.

---

# 2. AUDITORIA COMPLETA DO REPOSITÓRIO

Inspecione toda a estrutura do projeto.

Identifique:

- Linguagens utilizadas.
- Versão Go definida no projeto.
- go.mod e go.sum.
- Organização dos pacotes.
- Entry point da aplicação.
- CLI e comandos disponíveis.
- Sistema de configuração.
- Dependências externas.
- Engines criptográficos.
- Implementação TLS.
- Implementação de testes.
- Scripts de instalação.
- Scripts de build.
- Dockerfiles, se existentes.
- GitHub Actions existentes.
- Documentação.
- Licença.
- Arquivos de configuração.
- Recursos de distribuição.

Não presuma que a arquitetura atual está correta.

Avalie a arquitetura existente antes de propor alterações.

Não reescreva o projeto inteiro quando uma correção localizada for suficiente.

## 2.1 Inspeção Go

Executar:

```bash
go version
go env
go list ./...
go mod verify
go mod tidy -diff
```

Identificar:

- Imports inválidos.
- Dependências desnecessárias.
- Dependências desatualizadas ou vulneráveis.
- Pacotes sem utilização.
- Ciclos de dependência.
- Problemas de compatibilidade.
- Erros de compilação.
- Problemas de organização.
- APIs obsoletas.
- Código duplicado.
- Tratamento incorreto de erros.

Não atualizar indiscriminadamente todas as dependências.

Avaliar compatibilidade antes de atualizar qualquer pacote.

Preservar a versão mínima de Go definida pelo projeto, salvo quando uma alteração tecnicamente necessária for justificada.

---

# 3. CORREÇÃO DE BUGS E FALHAS

Realize uma auditoria funcional completa.

## 3.1 CLI

Validar:

- `rdktls`
- `rdktls --help`
- `rdktls -h`
- `rdktls --version`
- `rdktls version`
- `rdktls scan`
- `rdktls pqc`
- `rdktls certificate`
- `rdktls detect`
- `rdktls server`
- `rdktls engines`

Os comandos devem refletir as funcionalidades efetivamente implementadas.

Corrigir:

- Argumentos inválidos.
- Flags não reconhecidas.
- Mensagens de erro inadequadas.
- Defaults incorretos.
- Falhas de parsing.
- Problemas de entrada interativa.
- Comportamentos inesperados.
- Encerramento incorreto da aplicação.
- Problemas de compatibilidade com shells.

Não inventar funcionalidades para fazer os comandos parecerem implementados.

## 3.2 TLS e criptografia

Auditar cuidadosamente:

- Negociação TLS.
- TLS 1.2.
- TLS 1.3.
- SNI.
- Verificação de certificados.
- Cadeia de certificados.
- Expiração de certificados.
- Validação de hostname.
- Algoritmos de assinatura.
- Grupos de troca de chaves.
- Configuração de cipher suites.
- Tratamento de timeouts.
- Conexões interrompidas.
- Erros de handshake.

## 3.3 Pós-quântica

Verificar a implementação real das funcionalidades pós-quânticas.

Avaliar suporte e detecção de:

- ML-KEM-512.
- ML-KEM-768.
- ML-KEM-1024.
- ML-DSA-44.
- ML-DSA-65.
- ML-DSA-87.
- SLH-DSA, quando suportado pelo backend.
- X25519MLKEM768.
- SecP256r1MLKEM768.
- SecP384r1MLKEM1024.

Regras técnicas:

- Não confundir algoritmos KEM com algoritmos de assinatura.
- Não tratar ML-KEM como uma assinatura de certificado.
- Não afirmar que um servidor é pós-quântico apenas porque o cliente suporta ML-KEM.
- Diferenciar suporte local do suporte efetivamente negociado com o servidor remoto.
- Não afirmar compatibilidade de um engine sem realizar uma verificação real.
- Detectar recursos de acordo com a versão e capacidades do backend.

Validar engines:

1. Native Go.
2. OpenSSL.
3. wolfSSL.

A ausência de uma engine opcional não deve quebrar a aplicação.

A aplicação deve informar claramente quando uma engine não está instalada ou não possui suporte à funcionalidade solicitada.

## 3.4 NGINX e Apache

Se a funcionalidade estiver implementada, validar:

- Detecção do NGINX.
- Detecção do Apache HTTP Server.
- Identificação de versões.
- Identificação do backend TLS.
- Verificação de módulos.
- Inspeção de configurações.
- Validação de configurações.
- Geração de configurações de exemplo.

Não modificar automaticamente configurações de produção.

Qualquer alteração de configuração deve exigir autorização explícita, backup e validação prévia.

---

# 4. QUALIDADE DE CÓDIGO

Implementar correções necessárias para manter qualidade e previsibilidade.

Executar:

```bash
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go build ./...
```

Se o projeto possuir ferramentas adicionais de lint, executá-las.

Verificar:

- Race conditions.
- Goroutines não finalizadas.
- Memory leaks evidentes.
- Recursos não fechados.
- Context cancellation.
- Timeouts.
- Tratamento de erros.
- Panics evitáveis.
- Problemas de concorrência.
- Vazamento de informações sensíveis nos logs.

Adicionar testes unitários para os bugs encontrados.

Adicionar testes de integração quando forem apropriados.

Criar mocks para dependências externas quando necessário.

Os testes não devem depender exclusivamente de serviços públicos disponíveis na Internet.

Não transformar testes de conectividade externa em testes unitários obrigatórios.

---

# 5. SEGURANÇA

Executar auditoria de segurança.

Verificar:

- Dependências vulneráveis.
- Exposição de credenciais.
- Injeção de comandos.
- Execução insegura de processos externos.
- Validação de argumentos.
- Path traversal.
- Manipulação insegura de arquivos.
- Permissões de arquivos.
- Verificação de certificados TLS.
- Configurações criptográficas inseguras.
- Vazamento de informações sensíveis.
- Dependências sem manutenção.

Executar, quando disponíveis:

```bash
govulncheck ./...
```

E:

```bash
gosec ./...
```

Se as ferramentas não estiverem instaladas, avaliar a possibilidade de instalá-las em um ambiente apropriado ou documentar a limitação.

Não desabilitar a verificação TLS para facilitar testes.

Não incluir secrets em arquivos de configuração, exemplos, logs ou workflows.

Não publicar artefatos contendo credenciais.

---

# 6. IMPLEMENTAÇÃO DO CI/CD

Criar ou corrigir os workflows do GitHub Actions.

Diretório:

`.github/workflows/`

O pipeline deve ser dividido em etapas independentes e reutilizáveis sempre que possível.

## 6.1 Workflow de CI

Criar:

`.github/workflows/ci.yml`

Executar automaticamente em:

- Pull requests.
- Push na branch principal.
- Push em branches de desenvolvimento.
- Execução manual.

Etapas obrigatórias:

1. Checkout do repositório.
2. Configuração da versão Go.
3. Download das dependências.
4. Verificação de integridade das dependências.
5. Validação do go.mod e go.sum.
6. gofmt.
7. go vet.
8. Testes unitários.
9. Testes com race detector.
10. Build.
11. Validação de segurança.
12. Validação da documentação.

Usar permissões mínimas:

```yaml
permissions:
  contents: read
```

Utilizar versões estáveis e explícitas das Actions.

Não utilizar `@master`, `@main` ou referências flutuantes quando houver uma versão estável adequada.

Utilizar cache de Go quando apropriado.

## 6.2 Matriz de compilação

Criar uma matriz para os sistemas suportados pelo projeto.

Avaliar:

- Linux AMD64.
- Linux ARM64.
- Windows AMD64.
- macOS AMD64.
- macOS ARM64.

Não declarar uma plataforma como suportada se a compilação ou os testes não forem viáveis.

Validar build com CGO habilitado e desabilitado quando aplicável.

Para OpenSSL e wolfSSL:

- Não exigir bibliotecas opcionais no build nativo.
- Separar dependências opcionais.
- Validar detecção das bibliotecas.
- Não afirmar suporte quando a biblioteca não estiver presente.
- Documentar requisitos específicos de cada engine.

## 6.3 Workflow de segurança

Criar:

`.github/workflows/security.yml`

Incluir verificações adequadas:

- Dependências vulneráveis.
- gosec.
- govulncheck.
- Verificação de secrets, se uma ferramenta apropriada estiver disponível.
- Verificação de permissões dos workflows.

O workflow não deve expor secrets.

## 6.4 Workflow de documentação

Criar:

`.github/workflows/docs.yml`

Validar:

- Markdown.
- Links internos.
- Estrutura dos documentos.
- Arquivos referenciados.
- Presença da logo no README.
- Consistência dos nomes dos comandos.
- Ausência do caractere Unicode `U+2014`.

REGRA ABSOLUTA:

NUNCA utilizar o caractere `U+2014` em documentos `.md` ou `.mdx`.

Usar ponto, vírgula, dois-pontos, parênteses ou hífen convencional.

Adicionar uma validação automatizada que falhe se o caractere estiver presente.

Exemplo:

```bash
if grep -RIn --include='*.md' --include='*.mdx' $'\u2014' .; then
    echo "ERROR: Forbidden em dash character found."
    exit 1
fi
```

## 6.5 Workflow de release

Criar:

`.github/workflows/release.yml`

O workflow deverá:

- Ser executado por tags de release.
- Executar novamente as verificações essenciais.
- Compilar os binários.
- Gerar checksums SHA256.
- Preparar os artefatos.
- Publicar os artefatos associados à release.
- Preservar logs e informações de build.

Permissões mínimas necessárias:

```yaml
permissions:
  contents: write
```

Essa permissão deve existir somente no workflow que efetivamente publica a release.

Não conceder permissões administrativas desnecessárias.

Não publicar artefatos antes de todas as etapas obrigatórias passarem.

---

# 7. BUILD E DISTRIBUIÇÃO

Gerar binários para as plataformas realmente suportadas.

Nome do executável:

`rdktls`

Exemplos de artefatos:

```text
rdktls_linux_amd64.tar.gz
rdktls_linux_arm64.tar.gz
rdktls_windows_amd64.zip
rdktls_darwin_amd64.tar.gz
rdktls_darwin_arm64.tar.gz
```

Os nomes são sugestões. Ajustar conforme a matriz efetivamente validada.

Incluir:

- Binário.
- README ou instruções de instalação.
- LICENSE, quando aplicável.
- Informações de versão.
- SHA256SUMS.

Adicionar metadados de compilação quando apropriado:

- Version.
- Git commit.
- Build date.
- Go version.

Não inventar valores de versão, commit ou data.

Utilizar linker flags para injetar metadados somente se a arquitetura atual do projeto permitir.

---

# 8. DOCUMENTAÇÃO

Revisar e atualizar:

- README.md.
- CONTRIBUTING.md.
- SECURITY.md.
- CHANGELOG.md.
- Documentação em `docs/`.

O README deverá apresentar:

1. Logo oficial rdktls.
2. Descrição do projeto.
3. Objetivos.
4. Funcionalidades efetivamente implementadas.
5. Requisitos.
6. Instalação.
7. Compilação.
8. Uso da CLI.
9. Engines criptográficos.
10. Recursos pós-quânticos.
11. Testes.
12. CI/CD.
13. Plataformas suportadas.
14. Segurança.
15. Licença.

Utilizar a logo original do projeto caso esteja disponível nos arquivos.

Não utilizar URLs `blob:` temporárias do ChatGPT.

Se a logo original não estiver disponível, não criar uma substituição e não afirmar que ela foi integrada.

Toda documentação deve respeitar a proibição absoluta do caractere `U+2014`.

Não anunciar funcionalidades planejadas como se já estivessem implementadas.

---

# 9. GIT E PUBLICAÇÃO DAS CORREÇÕES

Depois de corrigir os problemas e validar o projeto:

1. Revisar todas as modificações.
2. Conferir arquivos removidos e adicionados.
3. Verificar se não existem secrets.
4. Verificar se não existem arquivos temporários.
5. Conferir os testes.
6. Conferir os workflows.
7. Conferir a documentação.
8. Conferir a identidade Git.

Utilizar commits objetivos e descritivos.

Exemplos:

```text
fix: resolve TLS handshake validation issues
fix: improve cryptographic engine detection
test: expand TLS and PQC coverage
ci: implement automated validation workflows
docs: improve installation and usage documentation
```

Não criar commits vazios.

Não incluir alterações não relacionadas ao projeto.

Antes de enviar alterações:

```bash
git status --short
git diff --check
git diff --stat
```

Verificar a branch atual e as regras de proteção.

Não sobrescrever o trabalho de outras pessoas.

Se houver alterações remotas concorrentes, sincronizar e reconciliar cuidadosamente.

Fazer push somente após validar que o destino está correto e que a conta autenticada continua sendo `rsdenck`.

---

# 10. CRIAÇÃO DA RELEASE

A release deverá ser criada somente depois da conclusão e aprovação de todas as validações.

## Identificação oficial

Tag:

`rdktls_beta_001`

Título:

`rdktls Beta 001`

Tipo:

Pre-release.

Verificar primeiro se a tag já existe:

```bash
git ls-remote --tags origin refs/tags/rdktls_beta_001
```

Verificar também as releases existentes:

```bash
gh release list --repo rsdenck/rdktls
```

Não sobrescrever uma tag ou release existente.

Se já existir, interromper a publicação e informar o conflito. Não apagar ou substituir a release automaticamente.

## Pré-condições obrigatórias

Antes de publicar, confirmar:

- CI aprovado.
- Build aprovado.
- Testes unitários aprovados.
- Race detector aprovado.
- go vet aprovado.
- Verificação de dependências aprovada.
- Auditoria de segurança executada.
- Documentação validada.
- Nenhum `U+2014` em `.md` ou `.mdx`.
- Nenhum secret nos artefatos.
- Binários compilados.
- Checksums SHA256 gerados.
- Repositório sincronizado.
- Conta GitHub confirmada como `rsdenck`.

Se alguma condição obrigatória falhar, não publicar a release.

## Criar a tag

A tag deve apontar para o commit efetivamente validado.

Criar uma tag anotada:

```bash
git tag -a rdktls_beta_001 -m "rdktls Beta 001"
```

Conferir:

```bash
git show rdktls_beta_001
```

Enviar a tag:

```bash
git push origin rdktls_beta_001
```

Aguardar a execução do workflow de release e verificar seu resultado.

## Publicar a release

Usar GitHub CLI:

```bash
gh release create rdktls_beta_001 \
  --repo rsdenck/rdktls \
  --title "rdktls Beta 001" \
  --notes-file RELEASE_NOTES.md \
  --prerelease
```

Anexar os artefatos e checksums gerados pelo pipeline, caso o workflow não faça isso automaticamente.

Não duplicar a publicação se o workflow já tiver criado a release.

As notas devem conter somente informações confirmadas pelas alterações realizadas e pelos testes executados.

Não inventar funcionalidades ou resultados.

---

# 11. VALIDAÇÃO FINAL NO GITHUB

Depois da publicação:

Verificar:

```bash
gh auth status
gh api user --jq '.login'
gh release view rdktls_beta_001 --repo rsdenck/rdktls
gh run list --repo rsdenck/rdktls --limit 20
```

Confirmar:

- Release existente.
- Tag correta.
- Commit correto.
- Pre-release habilitada.
- Artefatos disponíveis.
- Checksums disponíveis.
- Workflows concluídos.
- CI aprovado.
- Downloads acessíveis.
- Notas de release corretas.

Se houver falha após a publicação, avaliar a causa e corrigir por meio de uma nova versão ou atualização controlada. Nunca reescrever a tag publicada silenciosamente.

---

# 12. CRITÉRIO DE CONCLUSÃO

A tarefa só estará concluída quando:

- O código tiver sido auditado.
- Os bugs encontrados tiverem sido corrigidos.
- Os testes necessários tiverem sido implementados.
- Os testes existentes tiverem passado.
- A compilação tiver sido validada.
- O CI/CD estiver implementado e funcional.
- A documentação estiver consistente.
- A validação do Markdown estiver funcionando.
- A conta GitHub utilizada for `rsdenck`.
- As alterações estiverem sincronizadas com o GitHub.
- A release `rdktls_beta_001` estiver publicada.
- Os artefatos e checksums estiverem disponíveis.

## Relatório final da execução

Ao terminar, apresente um resumo objetivo com:

1. Bugs encontrados.
2. Bugs corrigidos.
3. Arquivos alterados.
4. Testes executados e resultados.
5. Sistemas e arquiteturas compilados.
6. Vulnerabilidades identificadas e situação.
7. Workflows criados ou corrigidos.
8. Situação da documentação.
9. Commit publicado.
10. Tag publicada.
11. URL da release.
12. Artefatos disponíveis.
13. Pendências e limitações reais.

Não declare sucesso se alguma etapa obrigatória não tiver sido concluída.

Se houver bloqueios, explique exatamente o que falhou e o que falta para concluir.

**OBJETIVO FINAL: entregar uma versão rdktls Beta 001 funcional, testada, compilada, documentada e publicada no GitHub, com CI/CD automatizado e qualidade suficiente para servir de base ao desenvolvimento das próximas versões.**
