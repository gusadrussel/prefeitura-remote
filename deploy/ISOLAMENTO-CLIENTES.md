# Plano de isolamento entre clientes

## Estado atual e limite de uso

O serviço atual é de um único domínio administrativo. Não disponibilizar cadastro de empresas ou clientes, nem apresentar o painel como isolado para múltiplas empresas até que todas as barreiras abaixo estejam implementadas e testadas. Não há, no modelo atual, entidade de empresa ou vínculo de empresa em usuários, códigos de ativação, computadores, mensagens e chamados. O fluxo atual e o painel continuam disponíveis para o uso próprio existente.

Os fatos abaixo são da revisão do código, não um teste aprovado de isolamento Alfa/Beta:

| Área | Situação atual | Barreira necessária |
| --- | --- | --- |
| Identidade e login | Técnicos e nomes são globais; existe também uma identidade administrativa bootstrap global. | Autenticação identifica um usuário e sua associação ativa a um espaço. Tratar bootstrap como administração operacional separada, sem acesso implícito às operações dos clientes. |
| Emissão e consumo do código | O código e o computador têm `workspace_id`, por enquanto restrito no banco ao valor `default`; a ativação copia esse valor na mesma transação de consumo único. | Associar o código ao espaço autorizado do emissor quando usuários e demais dados tiverem isolamento completo. Não aceitar espaço escolhido pelo cliente. |
| Computadores | Listagem global; detalhe, autorização, revogação e alteração de nome consultam por ID global. | Toda consulta e mutação exige escopo do espaço autenticado, inclusive antes de iniciar consentimento. Um ID de outro espaço deve receber a mesma resposta de um ID inexistente. |
| Canal e visualizador | Canal do agente consulta identidade global; ticket de tela, consentimento e viewer são vinculados a computador, agente e principal, sem espaço. | Vínculo imutável ao espaço em conexão, ticket, consentimento e sessão; conferir associação, usuário, computador e credencial na emissão, consumo e durante a sessão. Revogação ou mudança de vínculo encerra os canais existentes. |
| Chat e chamados | Mensagens referenciam computador; chamados podem não ter computador. Consultas e atualizações não filtram espaço. | Espaço obrigatório também para chamado sem computador; garantir por integridade referencial que mensagens, chamados, agente e técnico pertençam ao mesmo espaço. Filtrar leituras e escritas no servidor. |
| Auditoria e sessões ativas | Eventos e lista de sessões não carregam escopo de empresa. | Associar espaço e ator confiáveis a cada evento e filtrar qualquer consulta de auditoria e sessões por espaço, sem registrar códigos ou credenciais. Separar auditoria operacional global. |

## Primeira etapa implementada

A migração identifica códigos e computadores existentes como `default`, preservando autorização e credenciais. O banco aceita somente esse valor nesses dois campos; não há tabela de empresas, cadastro público nem segundo espaço utilizável. A ativação extrai o vínculo do código consumido atomicamente, ignorando o espaço indicado pelo cliente. A migração legada, rejeição de outro valor e ativação foram testadas em SQLite; o ensaio com PostgreSQL deve ser registrado separadamente quando executado. Esta etapa prepara dados; **não constitui isolamento**, nem habilita vendas.

Antes de integrar essa etapa, projetar o esquema completo e as restrições entre tabelas. Vincular gradualmente só parte dos dados sem impedir criação de um segundo espaço produziria uma falsa sensação de segurança. O cadastro de novos clientes deve permanecer sem implementação pública até o teste de aceitação completo passar.

## Sequência para implementação completa

1. Definir espaços e associações de usuários com papéis por espaço. Definir operação de migração e reversão em uma cópia, incluindo o usuário bootstrap e contas globais legadas. Proibir associação ambígua ou ausente e impedir exclusões que deixem dados órfãos.
2. Acrescentar escopo obrigatório a códigos, computadores, mensagens, chamados, solicitações e auditoria; usar chaves estrangeiras compostas ou outras restrições verificáveis para evitar relações cruzadas mesmo com erro de aplicação. Resolver unicidade de nomes de usuário e migração dos registros existentes antes de mudar autenticação.
3. Centralizar resolução do espaço a partir da sessão autenticada. Aplicar a todas as consultas, contagens, paginações, filtros, mutações, emissão de códigos e tarefas em segundo plano. IDs e parâmetros fornecidos pelo navegador ou agente nunca definem autoridade.
4. Incorporar espaço e identidade estável do operador nos registros efêmeros de conexão, consentimento, ticket e viewer. Validar novamente a associação em eventos, reautenticação, expiração e revogação. Encerrar a sessão caso qualquer vínculo deixe de ser válido.
5. Manter o instalador único: a configuração inicial usa apenas o código de ativação, cujo espaço é resolvido no servidor. Garantir que métodos legados de enrollment global e provisionamento CLI sejam desabilitados ou explicitamente limitados ao espaço padrão antes da abertura a terceiros.
6. Adicionar interface de administração por espaço e mecanismos operacionais de suporte somente depois das barreiras. Separar contas administrativas da plataforma das contas dos clientes e documentar explicitamente qualquer acesso de suporte e sua auditoria.

## Testes obrigatórios de aceitação

Criar espaços sintéticos Alfa e Beta com usuários, códigos, computadores, mensagens, chamados e sessões distintos em PostgreSQL real. Para cada teste negativo usar uma credencial válida da Alfa e IDs reais da Beta; verificar resposta, ausência de efeitos no banco e ausência de envio ao agente da Beta. Repetir com a direção invertida e com recursos inexistentes para conferir que a resposta não revela existência. Incluir simultaneidade no consumo de códigos e reinício do backend e do banco.

- Listar, buscar, paginar e consultar detalhe/inventário de computadores; renomear, aprovar, revogar e girar credencial.
- Emitir código em Alfa, ativar agente e comprovar vínculo exclusivo com Alfa; rejeitar reuso, código expirado e concorrência. Testar que nenhum parâmetro do cliente troca o espaço.
- Solicitar, consultar e cancelar visualização e controle de computador de Beta; tentar usar tickets e IDs de consentimento de Beta em Alfa, inclusive no WebSocket de tela e em mensagens de sessão. Testar revogação de usuário, computador e associação durante sessão ativa.
- Tentar autenticar canal de agente com identidade ou credencial de outro computador; testar encaminhamento de quadros, mensagens, comandos e eventos entre conexões. Comprovar que não chegam ao outro espaço.
- Listar e enviar chat; listar, criar, consultar e atualizar chamados inclusive sem computador; consultar auditoria e sessões ativas. Testar referências cruzadas e paginação.
- Testar usuários sem associação, associação suspensa, expiração, logout e bootstrap; testar códigos e fluxos legados de enrollment, além de acessos diretos por URL e ID conhecidos.
- Repetir os fluxos legítimos de ativação, aceite local separado para visualização e controle, interrupção local e auditoria. Verificar migração idempotente e preservação dos registros existentes, sem conceder novas permissões.

O estado de hoje não permite executar um teste Alfa/Beta representativo: os vínculos necessários ainda não existem. Sucesso dos testes atuais de autorização de dispositivo ou de consentimento não demonstra isolamento entre clientes.
