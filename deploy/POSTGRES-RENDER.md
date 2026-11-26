# Recuperação com PostgreSQL persistente

Este roteiro prepara um banco **novo e vazio**. Não é uma autorização para criar serviços, alterar o Render, fazer deploy, revogar credenciais ou reativar computadores. Execute o corte somente depois da autorização específica da pessoa responsável.

## Trilha independente da separação entre empresas

O corte para um PostgreSQL vazio deve usar uma revisão estável de uso próprio, com backend e painel da mesma revisão e esquema correspondente, sem depender da implementação experimental de múltiplos espaços. Mantenha essa revisão e a sequência de migração identificadas em uma branch ou commit local separado; não inclua alterações parciais de isolamento no corte por conveniência. Antes de escolher uma revisão para produção, repita os testes aplicáveis e confira as mudanças efetivamente incluídas.

O ensaio isolado anterior comprovou em PostgreSQL real o fluxo de ativação, aprovação, WSS e persistência após reinício. Isso não comprova as configurações do futuro provedor, a implantação no Render, a reversão de produção nem alterações posteriores ao ensaio. A URL do provedor e sua cadeia de certificados devem ser validadas no ambiente de destino, com backup e restauração testados, antes de qualquer corte.

O serviço observado usava SQLite local no Render Free; esse armazenamento é efêmero e pode desaparecer após deploy, reinício ou suspensão. A cópia de outubro contém um computador aprovado com ID diferente do PC atual: mantenha o arquivo original protegido e separado, sem importá-lo no banco principal. A recuperação desse registro é uma decisão independente. [Render Free](https://render.com/docs/free)

## Antes do corte

1. Escolha e autorize um PostgreSQL persistente. Confira limites, localização, acesso, política de backup e adequação aos dados antes de criar uma conta ou serviço. O Render PostgreSQL Free expira após 30 dias; opções como Neon e Supabase têm cotas e limitações próprias. [Neon](https://neon.com/pricing) · [Supabase](https://supabase.com/docs/guides/platform/free-project-pausing) · [Render](https://render.com/docs/free)
2. Identifique o serviço Render, versão em execução, banco e configurações vigentes. Registre referências seguras de recuperação sem copiar segredos para logs, terminal compartilhado, arquivos do projeto ou chat. Preserve o banco atual e qualquer backup que exista. No Render Free, não há shell nem disco persistente; não suponha que o SQLite atual possa ser exportado ou que o rollback do código o restaure.
3. Em um banco PostgreSQL novo e dedicado, confirme nome, destino e que todas as tabelas da aplicação estão vazias. Use conexão TLS com verificação de hostname (`sslmode=verify-full`) e certificados adequados. Separe a identidade de migração da identidade da aplicação; injete os dados de conexão por um gerenciador de segredos, sem colocá-los em histórico ou argumentos de processo.
4. Usando o mesmo código que será executado, com a identidade migradora e `PREFEITURA_DATABASE_URL` já definido de forma segura, inicialize e depois verifique o esquema:

   ```sh
   python -B -m server.migrate --apply
   python -B -m server.migrate
   ```

5. Aplique as permissões mínimas necessárias à identidade da aplicação, incluindo consumo de códigos de ativação e acesso às sequências; revise [roles.sql.example](debian/roles.sql.example). Verifique o esquema novamente com essa identidade e `PREFEITURA_AUTO_MIGRATE=false`. Teste em um banco descartável antes de usar o destino escolhido.
6. Configure e teste backup privado e restauração em outro banco. Documente quem tem acesso, frequência e retenção. Não use o banco de produção como destino de um ensaio de restauração.

## Corte, somente depois de autorizado

1. Combine uma janela de mudança. Confirme que o backend e o painel são compatíveis com o esquema, que existe caminho de volta e que os dados criados durante uma eventual tentativa de corte poderão ser preservados. Mudança de variável pode reiniciar o serviço e trocar o banco acessado.
2. Altere somente o destino do backend para o PostgreSQL preparado e defina `PREFEITURA_AUTO_MIGRATE=false`; mantenha as demais variáveis, os comandos existentes e um único worker. Não divulgue a URL ou seus segredos. Acompanhe o serviço, a saúde e os logs sem expor credenciais.
3. Confirme que o Console carrega o banco novo, inicialmente vazio. A ativação do PC depende de autorização separada: arquive apenas o perfil local indicado pelo fluxo oficial, gere um código de uso único e deixe o usuário digitá-lo na janela do cliente. Não solicite código no chat.
4. Confirme pelo novo ID público que o dispositivo aparece como pendente. Aprove-o pelo painel e confirme no cliente e nos logs que o WebSocket autenticado estabeleceu o canal; não confunda a aprovação com consentimento para visualização ou controle. Verifique ambos os consentimentos separadamente e o encerramento pelo usuário.
5. Após planejar uma reinicialização autorizada, valide novamente que cadastro, aprovação e conexão sobrevivem. Faça backup e teste sua restauração isoladamente.

## Retorno ao estado anterior

Se o serviço falhar, suspenda novas ativações e preserve os dados do PostgreSQL, inclusive os criados após o corte. Avalie a reversão com a pessoa responsável antes de alterar configuração. Restabelecer a configuração anterior pode apontar para um SQLite vazio ou já perdido e não transfere automaticamente dados novos; não afirme que essa ação recupera o inventário. Confirme saúde, autenticação e o banco realmente em uso após qualquer retorno. Guarde cópias verificadas antes de outra tentativa.

## Recuperação separada da cópia de outubro

Não importe a cópia no banco novo principal por padrão. Primeiro confirme a identidade do equipamento e receba autorização para essa recuperação. Preserve o original, valide integridade e migre **uma cópia** do esquema antigo em ambiente isolado. Ensaie a importação em PostgreSQL descartável vazio, compare contagens e aprovações e revise as credenciais antigas antes de qualquer uso. O comando `tools.import_sqlite` exige um destino PostgreSQL explicitamente nomeado, vazio e com `sslmode=verify-full`; seu fluxo completo com TLS no provedor precisa ser validado antes da execução real.
