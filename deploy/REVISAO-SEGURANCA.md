# Revisão de segurança e qualidade

Esta revisão trabalha sobre a branch local `vyntra-seguranca-isolamento`. Não representa certificação de segurança nem autorização para usar o sistema com múltiplos clientes. Não altera produção ou o perfil local existente.

## Correções e evidências

| Prioridade | Comportamento anterior | Mudança | Verificação |
| --- | --- | --- | --- |
| Alta | Uma credencial podia ser rotacionada durante a espera pelo `hello`, ou um canal antigo aceitar resposta de consentimento ou receber comando antes do próximo heartbeat. | O servidor revalida credencial e autorização no `hello`, antes de respostas de consentimento e antes de enviar comandos; quando necessário, envia parada e encerra o canal antigo. | Regressões específicas em `test_websocket` e `test_screen_api`; ensaio com PostgreSQL real e HTTPS/WSS confirmou que rotação pelo painel encerra o canal antigo e aceita a nova credencial. |
| Alta | Ticket temporário de visualização era colocado na URL do WebSocket e podia aparecer em logs de acesso. | O painel envia o ticket por subprotocolo; o backend aceita apenas o protocolo fixo e um ticket válido, seleciona somente o protocolo fixo e rejeita query strings. | Testes de ticket, autorização e uso único; ensaio PostgreSQL/HTTPS/WSS com consentimento real de visualização e protocolo novo. O controle sem consentimento separado foi recusado. |
| Alta | Após falha do WebSocket, o cliente podia esperar o fechamento do transporte antes de parar captura e controle. | A limpeza local é iniciada antes de sair do contexto de rede. | Regressão verifica a ordem, além dos testes de captura e controle. |
| Média | Mensagens de exceção da interface, bandeja e backend de entrada podiam incluir dados sensíveis em logs. | Logs preservam tipo e localização, sem mensagem bruta; código de erro transmitido para controle contém somente a classe. | Testes com exceções sintéticas contendo segredos verificam que os valores não aparecem. |
| Média | Respostas contendo tokens ou tickets e arquivos do painel não declaravam proteção uniforme contra cache. | Respostas sensíveis e arquivos do painel usam `Cache-Control: no-store`; script do painel tem URL versionada. | Testes de cabeçalhos, dashboard e endpoints. |

O executável de teste local foi compilado com `--client-only`, sem instalador. Num serviço isolado, após três respostas 503 o cliente apresentou a janela, reconectou por WSS, reaproveitou uma única coleta de inventário e não abriu janelas de terminal visíveis. Esse teste observa processos e janela, não prova consentimento visual ou todas as condições de rede. O executável não foi publicado nem instalado.

Na revisão, a suíte completa executou 206 testes com sucesso; a sintaxe do JavaScript também foi verificada. O PostgreSQL 17.12 descartável foi iniciado apenas em loopback e parado ao final. No ensaio HTTPS/WSS, ativação, pendência, aprovação e conexão sobreviveram ao reinício do banco e do backend. Uma execução simultânea com outros testes teve timeout no handshake de identidade inválida; a repetição isolada passou. As regressões específicas de rotação durante o `hello` e antes do heartbeat foram exercitadas no TestClient, enquanto a rotação de canal ativo também foi testada em PostgreSQL e WSS reais.

## Limites e próximos controles

- Não existe isolamento por empresa: não há escopo em usuários, códigos, dispositivos, chats, chamados, sessões ou auditoria. Não criar clientes novos nem abrir o serviço para venda antes da implementação e dos testes de [isolamento entre clientes](ISOLAMENTO-CLIENTES.md), incluindo os casos Alfa/Beta.
- O protocolo novo elimina o ticket da URL gerada pelo painel atualizado, mas o ticket ainda passa no cabeçalho `Sec-WebSocket-Protocol`. Proxy, observabilidade e logs de debug devem omitir esse cabeçalho e as queries. Abas abertas com o painel antigo precisam ser recarregadas; antes disso podem tentar enviar ticket na URL, mesmo que o backend o recuse. Consulte [SEGURANCA-VIEWER.md](SEGURANCA-VIEWER.md).
- HTTP do backend depende da terminação e política do proxy. Verificar redirecionamento HTTPS e configuração de proxy confiável no corte, sem transmitir credenciais por HTTP. Não expor diretamente a porta do backend.
- Se o backend nativo de entrada travar indefinidamente, a espera pela thread de controle pode atrasar a limpeza. Não foi demonstrada uma solução segura que libere teclas e interrompa a operação bloqueada; tratar antes de confiar no controle remoto em ambiente não supervisionado.
- O token administrativo compartilhado identifica o principal compartilhado na auditoria, não uma pessoa. Use contas individuais quando possível e não apresente auditoria compartilhada como atribuição pessoal.
- A conectividade com o provedor PostgreSQL, seus certificados, cotas e backups ainda precisa ser verificada antes do corte. [Roteiro de recuperação](POSTGRES-RENDER.md). Não importar por padrão a cópia antiga.

O teste de importação da cópia de outubro em PostgreSQL real usou a rotina de cópia em banco isolado após migração de uma cópia SQLite e conferiu contagens e aprovação. Não validou o comando completo de importação com TLS remoto. A cópia original permanece preservada.
