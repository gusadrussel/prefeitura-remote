# Preparação protegida de atualizações

O monitor interativo usa uma chave pública acessível em modo de leitura no
perfil gerenciado, `update-public-key.bin`. Ela serve apenas para verificação e
download na sessão do usuário. **Essa chave não é a autoridade para executar um
instalador elevado**, mesmo quando o arquivo tem ACL validada.

A preparação elevada em `agent/privileged_update.py` exige arquivos separados
sob `ProgramData/PrefeituraRemoteManaged/updates/`:

* `trusted-ed25519.pub`: exatamente 32 bytes de chave pública Ed25519, obtida
  por um canal confiável e implantada por administrador.
* `version-floor.json`: objeto JSON contendo `highest_version`, com a maior
  versão estável confirmada, e opcionalmente `sha256`, o hash do pacote dessa
  versão. Após uma atualização confirmada, ambos são gravados juntos. Pisos
  antigos sem hash continuam aceitando versões superiores; recuperar a mesma
  versão exige um hash previamente registrado e correspondente.

O diretório e ambos os arquivos devem ter proprietário e DACL protegidos,
permitindo acesso integral somente a Administradores e SYSTEM, sem ACEs
herdadas ou de usuário e sem pontos de reparsing. A preparação valida essas
condições e exige elevação; ela não copia a chave do perfil do usuário. Se o
monitor e a futura instalação elevada usarem o mesmo canal, a chave em modo de
leitura deve corresponder à chave de confiança administrativa. A autenticidade
de ambas deve ser verificada durante o provisionamento, independentemente do
servidor que distribui atualizações.

Uma compilação que recebe explicitamente `--update-public-key` inclui a chave
pública candidata no instalador. Após validar caminhos e permissões, o
provisionador inicializa o piso protegido e fixa a chave; ele preserva o piso
existente, recusa troca de chave e falha se a chave protegida existir sem o
piso. Essa rotina depende de um instalador obtido por canal confiável: o
instalador de homologação atual não possui assinatura Authenticode. A origem da
chave deve ser verificada independentemente do servidor. Sem uma chave
explícita, a compilação não provisiona a confiança. Não há chave privada
embutida no aplicativo ou no servidor.

O módulo elevado consulta novamente o manifesto e baixa novamente o pacote,
valida assinatura, versão, tamanho e SHA-256 e grava os bytes em arquivo
exclusivo com ACL administrativa. O pacote do cache do usuário nunca é
promovido a instalador confiável. A preparação não executa o arquivo e não
altera o piso.

O backend em `agent/binary_updater.py` trata exclusivamente pacotes do canal
assinado `windows-x64-client`: o artefato precisa ser o `Vyntra.exe` completo,
compatível com o servidor, os dados e o perfil já instalados. Esse canal **não
aceita um instalador Inno** nem uma atualização que dependa de mudar arquivos
adicionais, serviços, registro, atalhos ou esquema. A ferramenta de publicação
deve assegurar essa compatibilidade; o manifesto atual não contém uma faixa
de compatibilidade verificável automaticamente.

O backend mantém backup e diário protegidos, troca o executável e, se a
verificação falhar, tenta restaurar o anterior. A confirmação exige hash,
versão PE, execução de `--distribution-self-check` e uma verificação operacional
fornecida pelo chamador. O código do auxiliar prepara a execução da sonda de
comunicação e a reinicialização com o token não elevado do usuário autorizado.
Essas chamadas Windows foram testadas somente com interfaces simuladas. A
coordenação do cliente é experimental e não está ligada ao fluxo normal; o
instalador não agenda nem ativa o auxiliar.

O supervisor experimental em `agent/update_supervisor.py` guarda um marcador
antes da transferência, registra eventos protegidos e tenta recuperar estados
incompletos com espera crescente. Ele limita os lançamentos do agente a oito e
exige intervenção administrativa se esse limite for atingido. Seu acionamento
periódico e após o boot ainda não foi instalado, e as verificações de sessão,
ACL, reinício e falha de energia foram exercitadas somente com simulações.

Para habilitar atualização automática real ainda são necessários: distribuição
autenticada e rotação de chaves; validação das permissões do auxiliar antes de
seu carregamento; agendamento elevado e um supervisor durável que retome a
operação após falhas, inclusive com atualizações desativadas; integração da
coordenação ao cliente; e testes reais de UAC, ACL, sessão, substituição e
recuperação em Windows elevado e ambiente descartável. A troca
somente do executável também deixa a versão exibida pelo instalador Inno
inalterada. Não habilite o backend até resolver e validar essas limitações.

## Confiança, assinatura e rotação

O arquivo de chave recebido em `--update-public-key` é um ponto de confiança,
não uma prova de origem. O operador precisa verificar seu SHA-256 por um canal
independente e confiável antes da compilação e comparar com o relatório gerado.
O instalador não deve conter chaves privadas. A chave Ed25519 privada deve ficar
em infraestrutura de assinatura controlada e fora do repositório, dos logs e
dos artefatos de instalação. O provisionador original recusa trocar a chave.
Há agora uma implementação experimental de política assinada por raiz separada
e estado protegido em `agent/update_policy_store.py`, usada pela preparação e
recuperação privilegiadas quando provisionada. Ela exige gerações sequenciais,
preserva revogações, bloqueia retorno a versões revogadas e falha em caso de
estado incompleto. A primeira política precisa corresponder à chave legada.
O provisionador também publica a política assinada numa visão protegida e
legível pelo usuário; o monitor a verifica em cada consulta, enquanto o
auxiliar revalida o estado administrativo antes de aplicar. Instalações R8
que já tenham política precisam reaplicar a mesma política e raiz para criar
essa visão. O instalador ainda não provisiona a raiz por canal independente;
portanto a rotação não funciona ponta a ponta nem está habilitada para produção. Chave comprometida
requer suspender a publicação até haver procedimento operacional seguro.

O diário registra o identificador da chave que autenticou o manifesto da versão
de destino. Após confirmação, a proveniência protegida associa versão, hash e
assinante, e uma cópia acompanha o backup. Na presença de chaves revogadas,
uma versão anterior com proveniência conhecida só pode ser restaurada se o
hash coincidir e o assinante não estiver revogado. A proveniência inicial ou
legada desconhecida continua bloqueada nessas condições. O estado protegido
depende das ACLs administrativas e não protege contra administrador comprometido.

A ferramenta offline `tools/sign_update_policy.py` produz uma política assinada
com a chave privada raiz, que deve permanecer exclusivamente no ambiente de
assinatura. A primeira geração exige `--generation 1` e `--active-public-key`
contendo 32 bytes; transições seguintes exigem `--previous-policy` autenticada
pela mesma raiz, próxima geração sequencial e repetição de todas as revogações
anteriores usando `--revoke-key` e `--revoke-version`. Ao trocar a chave ativa,
o SHA-256 da chave pública anterior deve constar entre as revogadas. A ferramenta
verifica a transição antes de gravar um novo arquivo e não sobrescreve arquivos
existentes. `--encrypted-key` solicita a senha sem eco. Sua saída não provisiona
a política nem comprova a cadeia de distribuição de confiança.

Authenticode autentica o editor do executável ou instalador perante as políticas
de confiança do Windows; Ed25519 autentica o manifesto e o hash do pacote de
atualização. Uma não substitui a outra. O relatório da compilação consulta o
resultado de Authenticode para cliente, auxiliar e instalador quando presentes;
`NotSigned` ou `CheckUnavailable` não é assinatura válida. Essas verificações
não comprovam a integridade de todos os arquivos de um bundle nem protegem sua
inicialização. A distribuição de produção requer certificado de assinatura,
processo de assinatura protegido e validação independente no ambiente alvo.

O processo de compilação aceita assinatura opcional via Windows SDK SignTool:
`--signtool CAMINHO_ABSOLUTO --signing-thumbprint IMPRESSAO_40_HEX --timestamp-url https://SERVIDOR_RFC3161`.
O operador deve fornecer um certificado de assinatura de código confiável e
acesso à sua chave privada pelo repositório de certificados do usuário ou pelo
provedor de hardware, além de serviço RFC 3161 acessível. A impressão SHA-1
seleciona o certificado; os hashes da assinatura e do carimbo são SHA-256.
O processo assina cliente e auxiliar antes de empacotá-los, assina o instalador
depois, e exige veredito `Valid` do Windows para cada arquivo. Erro, aviso do
SignTool ou falha do carimbo interrompe a compilação. Não passe senhas ou chave
privada pelo comando, repositório ou instalador. Consulte a documentação
[SignTool da Microsoft](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool).
Não há ainda integração de assinatura de um bootstrapper nativo, porque esse
componente confiável ainda não existe na compilação. Uma assinatura Authenticode
válida sozinha não fixa a identidade do editor esperado nem garante a proteção
pré-carregamento de todas as dependências do auxiliar.

O instalador convencional verifica a versão do executável instalado, mas esse
arquivo pode estar ausente ou desatualizado após falha. Para não sobrescrever
um piso protegido, o instalador interrompe reinstalações quando encontra o piso
ou a chave protegida (inclusive objeto com tipo inválido). Isso preserva os
dados, mas também impede reinstalação ou atualização manual legítima de uma
instalação já provisionada até existir um procedimento de recuperação que
valide a ACL e o piso antes de executar código da instalação. O bloqueio não
detecta a remoção de todo o estado por um administrador, nem substitui a
validação de diretórios e pontos de reparsing antes do carregamento.
