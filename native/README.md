# Primitiva nativa de pinagem de arquivo

`vyntra_file_guard.c` abre um arquivo para leitura sem compartilhar escrita ou
exclusão, rejeita diretório e reparse point, calcula SHA-256 pelo mesmo handle
e só o entrega ao chamador se o digest corresponder. O chamador mantém o handle
aberto enquanto precisa impedir substituição. Arquivos vazios, não regulares
ou maiores que 1 GiB são rejeitados. Não há execução de processos na primitiva.

O hash esperado deve vir de fonte autenticada; nomes, ACLs, diretórios ancestrais,
inventário completo e a autenticidade do próprio executável do chamador precisam
ser verificados independentemente. **Isto não é um bootstrapper confiável e
não autoriza habilitar o atualizador.** Em particular, não protege DLLs por si
só nem impede alterações enquanto diretórios ancestrais não estiverem fixados.

Para compilar e executar somente o teste em Windows usando Zig portátil:

```powershell
./tools/test_native_guard.ps1 -Zig 'C:\caminho\para\zig.exe'
```

O teste cria um arquivo temporário `abc`, confirma o SHA-256 conhecido, verifica
que escrita e exclusão concorrentes são recusadas e verifica rejeição de hash
incorreto. Ele não instala Vyntra, não inicia o auxiliar nem valida UAC ou ACL.
O teste foi compilado com linkagem mínima e executado no Windows sob a conta
atual: hash, recusa de escrita/exclusão concorrente e rejeição de arquivo sem
assinatura passaram. O teste opcional de assinatura incorporada é descrito
abaixo. Ele não autentica o próprio executável do chamador e não valida UAC,
ACL, ancestrais ou boot. A demora
anterior ocorria durante a primeira construção do runtime MinGW; a linkagem
mínima do teste evita essa etapa.
O compilador de desenvolvimento usado nesta etapa foi Zig 0.17.1, obtido de
`https://ziglang.org/download/0.17.1/zig-x86_64-windows-0.17.1.zip`; o SHA-256
conferido foi `b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e`.

`vyntra_acl.c` acrescenta verificação conservadora de proprietário e DACL,
rejeita reparse points e obtém handles de diretórios sem compartilhar escrita
ou exclusão. A verificação de ancestral permite criação de filhos não
relacionados, mas rejeita direitos de excluir filhos ou modificar o próprio
diretório por identidades não confiáveis. O teste nativo executou no Windows
verificações de descritores construídos em memória (leitura, escrita ampla,
exclusão de filho, negação, proprietário e ausência de DACL) e confirmou que
um arquivo não é aceito como diretório. Não foram verificadas ACLs reais da
instalação, nem se os handles protegem todos os componentes durante a carga.
Essas rotinas continuam isoladas e não constituem bootstrapper ou autorização
para ativar o auxiliar.

O roteiro também verificou e rejeitou no Windows a ACL real herdada de um
arquivo temporário de propriedade do usuário, sem alterar essa ACL. Ele não
validou uma ACL segura de instalação; os descritores seguros permanecem
testados em memória.

`vyntra_bundle_guard.c` compõe essas rotinas para o caminho fixo em Program
Files, com uma tabela de nomes e hashes que deve ser incorporada em código
cuja origem já tenha sido autenticada de forma independente. Ele rejeita
tabelas ambíguas, entradas não listadas, ausentes ou reparse points, verifica
os hashes e a assinatura Authenticode do auxiliar com um certificado fixado e
mantém os handles verificados abertos. Não recebe comandos para executar nem
inicia processos. Os testes atuais verificam apenas entradas inválidas da
tabela e rejeição de tabela ausente, sem percorrer uma instalação real. Não
existe provisionamento seguro da tabela ou
do certificado, tampouco autenticação do próprio carregador antes de executá-lo.
Por isso este verificador não é uma âncora confiável nem habilita o atualizador.

O gerador `tools/prepare_bootstrap_table.py` aceita um bundle de build isolado,
um certificado público DER e seu SHA-256 obtido por canal independente. Ele
requer Authenticode válido para o auxiliar, confere o certificado e emite um
header C com os hashes e o pin. A validação do diretório de build não mantém
handles presos durante toda a compilação, portanto exige controle administrativo
exclusivo. O resultado não autentica o próprio carregador nem habilita tarefa.

`vyntra_bootstrap_guard.c` verifica o futuro carregador em caminho fixo com
ACL, SHA-256 e Authenticode fixado, mantendo handles abertos. A rotina exige um
chamador já autenticado e pins confiáveis: ela não estabelece essa confiança
por si só e não executa processos. O teste nativo cobre rejeição de entradas
ausentes, não uma instalação protegida real.

Quando o processo do VS Code fornece um executável com Authenticode incorporado
e válido, o roteiro também verifica o arquivo real e rejeita um pin alterado;
isso passou neste Windows. Esse teste não assina os componentes Vyntra, não fixa
a raiz do produto nem valida a instalação protegida. A rotina usada aqui não
aceitou um executável do sistema assinado somente por catálogo; componentes de
homologação devem ter assinatura Authenticode incorporada e testada.

`vyntra_bootstrap_guard.c` é uma fronteira separada que deve ser chamada por
um processo cuja autenticidade já tenha sido estabelecida independentemente.
Ela abre e valida os diretórios ancestrais e a ACL do caminho fixo
`Program Files/PrefeituraRemoteManaged/VyntraBootstrap.exe`, mantém os handles,
e exige hash SHA-256 e Authenticode com certificado fixado antes de retornar
sucesso. Não aceita caminho ou comando do cliente e não inicia processos. O
teste nativo verifica rejeição de hashes ausentes ou incorretos no Windows; não
existe teste positivo com certificado válido nem instalação protegida real.
Esta função não autentica o próprio chamador: sem um mecanismo externo que o
faça e forneça os pins de forma confiável, ela não permite ativar o atualizador.
