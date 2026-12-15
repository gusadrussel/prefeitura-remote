# Publicação de atualizações Vyntra

O servidor expõe manifestos já assinados e pacotes previamente publicados. Por padrão o repositório está desativado; configure `PREFEITURA_UPDATE_REPOSITORY` com o caminho absoluto de um diretório controlado exclusivamente pelo administrador. Sua estrutura é:

```text
<repositório>/windows-x64-client/stable/manifest.json
<repositório>/windows-x64-client/stable/packages/<sha256-em-minúsculas>
```

Os endpoints são `GET /api/v1/updates/windows-x64-client/stable/manifest` e `GET /api/v1/updates/windows-x64-client/stable/package/<sha256>`. O pacote nesse canal deve ser o executável autossuficiente do cliente, não o instalador Inno Setup; consulte [UPDATE_SECURITY.md](UPDATE_SECURITY.md). Plataforma e canal são rótulos de letras minúsculas, números e hífens. Os arquivos são públicos, não recebem credenciais e não devem conter segredos. Links simbólicos dentro do repositório são rejeitados. As respostas usam `Cache-Control: no-store`.

O operador gera o manifesto em uma máquina confiável, usando `tools/sign_update_manifest.py` e uma chave privada Ed25519 protegida **fora do servidor**. O pacote e o manifesto devem corresponder exatamente; use o SHA-256 assinado como nome do arquivo em `packages`. Primeiro publique o pacote completo e depois substitua o manifesto atomicamente, mantendo os pacotes antigos para downloads em andamento. Nunca modifique um pacote após publicá-lo. Revise a validade de `issued_at` e `expires_at` e a compatibilidade antes da publicação. Proteja o diretório contra escrita por usuários e pelo processo de serviço web.

Por exemplo, em um ambiente de assinatura com as dependências de `agent/requirements.txt` instaladas, gere o manifesto para um executável específico, substituindo os caminhos, a versão e as datas UTC por valores da publicação:

```sh
python -m tools.sign_update_manifest --private-key chave-privada.pem --encrypted-key --package Vyntra.exe --output manifest.json --version 1.5.1 --platform windows-x64-client --channel stable --issued-at 2026-12-09T00:00:00Z --expires-at 2026-12-16T00:00:00Z
```

A senha será solicitada sem eco; não envie o PEM ao servidor nem o inclua no repositório. Copie os bytes do executável para `packages/<sha256>` e, depois, publique o `manifest.json` já assinado. O diretório configurado deve existir no ambiente do servidor e conter esses arquivos: apenas habilitar a variável não cria nem publica uma versão. Se o provedor usar armazenamento efêmero, disponibilize os arquivos em armazenamento persistente ou reaplique-os em cada implantação; confira os dois endpoints pela URL HTTPS do serviço. A validade limitada do manifesto exige nova publicação antes do vencimento. Em qualquer caso, o cliente só aceita a chave confiável previamente instalada nele.

O proxy de produção deve fornecer HTTPS com certificado válido. O cliente deve usar a mesma origem HTTPS configurada para o servidor, autenticar o manifesto com uma chave pública confiável distribuída por canal seguro, conferir plataforma/canal e validade, impedir downgrade e verificar tamanho e SHA-256 antes de executar qualquer pacote. Uma assinatura sobre o manifesto vincula esses metadados aos bytes do pacote, mas publicar a rota não configura a chave de confiança nem habilita atualizações no cliente. A política de geração, guarda e rotação de chaves e de publicação da versão deve ser definida pelo operador.
