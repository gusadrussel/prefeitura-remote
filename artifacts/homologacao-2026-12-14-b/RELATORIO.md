# Relatório de homologação — 2026-12-14

## Implementado

- O cliente gerenciado cria o handoff real para o auxiliar SYSTEM quando há pacote autenticado em staging.
- O auxiliar continua responsável por revalidar perfil, ACL, política, manifesto, hash, backup, saúde e rollback.
- O instalador, quando compilado com a chave de atualização, provisiona a tarefa `VyntraUpdate` no boot e a remove na desinstalação.
- A build aceita uma raiz pública offline e uma política Ed25519 assinada, sempre fornecidas externamente e provisionadas pelo bundle protegido.
- O pacote gerado inclui cliente, auxiliar, chave de release, raiz pública e política assinada de homologação.

## Validação

- Suíte completa: **436 testes passaram; 3 ignorados**.
- Build Windows: cliente, auxiliar PyInstaller e instalador Inno Setup compilados.
- Self-check do cliente e do auxiliar: passou.
- `git diff --check`, compilação Python e diagnósticos do editor: sem erros funcionais.
- Nenhum instalador foi executado e nenhuma tarefa/serviço foi registrado neste computador.

## Artefatos

- Instalador: `Vyntra-Setup.exe`
- Cliente: `Vyntra.exe`
- Relatório da build: `build-report.json`
- SHA-256 do instalador: `2dae0901de16099788efe123ae625e525995f451d2a998079a89811d97eb1f3b`
- SHA-256 do cliente: `331053b72b3d951a11d26df9d69278e027cdb9b1cbf73534a43da5faea43d5b9`

## Bloqueios para atualização automática real

- A build é **NotSigned**: não há certificado Authenticode, SignTool, carimbo RFC 3161 ou bootstrapper nativo autenticado neste ambiente.
- As rotinas C nativas existentes ainda não foram compiladas e ligadas ao carregador/auxiliar; o compilador nativo não está instalado.
- A cadeia Ed25519 desta build usa chaves efêmeras de homologação, não uma raiz operacional verificada fora de banda.
- O servidor de atualização ainda precisa publicar, via HTTPS, o manifesto e os bytes correspondentes ao cliente assinado pela chave de release do ambiente-alvo.
- Não foram executados testes reais de UAC, ACL, reinicialização, desligamento abrupto ou tarefa SYSTEM em uma máquina descartável.

## Recomendação

**Não levar este instalador ao segundo computador como atualização automática final.** Ele serve para inspeção de empacotamento e homologação controlada. Antes do teste automático real, assine cliente, auxiliar, bootstrapper e instalador com certificado confiável, compile/integre o verificador nativo, substitua as chaves efêmeras por chaves operacionais verificadas e valide o ciclo em uma máquina descartável.
