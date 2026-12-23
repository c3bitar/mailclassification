# MailClassification para Roundcube

Plugin de classificação manual, reclassificação automática periódica e visualização protegida da pasta de phishing. Distribuído sob licença MIT.

## Classificação automática de phishing

O [modelo interno de detecção de phishing](MODELO-ANTIPHISHING.md) avalia identidade, autenticação, campanhas semelhantes, imagens, documentos e sinais externos. A cada 15 minutos, o Dovecot valida as propostas e move casos de alto risco para Phishing. A revisão das Hide segue regras próprias. A instalação e os testes ficam documentados no mesmo guia.

## Funcionalidades

- Menu **Classificar** para mover mensagens selecionadas para Lixo Eletrônico ou Spam. A classificação de phishing cabe ao sistema.
- **Lixo Eletrônico** é o nome exibido no Roundcube para a pasta IMAP `Indesejados`. O ícone é um envelope laranja com alerta. A barra lateral, o seletor de pastas e o menu usam o mesmo destino. O identificador interno e sua subpasta `Indesejados.Hide` continuam disponíveis para os filtros e o treinamento.
- Reclassificação automática, a cada 15 minutos, das mensagens que já estão em Spam e Phishing, usando o classificador interno no Dovecot.
- Integração com MailFolderAccess: apagar nessas caixas envia as mensagens para a Hide correspondente; o menu Classificar fica indisponível enquanto uma Hide está aberta.
- Ícones próprios e agrupamento dessas pastas na barra lateral e no seletor nativo de pastas.
- Leitura protegida de mensagens na pasta Phishing: sanitização HTML, bloqueio visual de links e imagens e exibição de destinos suspeitos.
- Bloqueio de classificação manual, importação, cópia e movimentação de ou para Phishing no webmail, inclusive em listagens mistas. A exclusão moderada e a recuperação administrativa continuam no MailFolderAccess.
- Integração opcional com um serviço local de inteligência de ameaças (cache RDAP/RIPEstat e investigação via socket Unix).

O reclassificador não faz a classificação inicial de mensagens novas e não envia denúncias a blocklists. O recebimento continua sob responsabilidade do antispam, antivirus e controles de anexos do MTA. Os indicadores SPF, DKIM e DMARC continuam no [MailSecurity](https://github.com/c3bitar/mailsecurity).

## Requisitos

- Roundcube com API de plugins, acesso IMAP e tema compatível com o toolbar e os seletores utilizados pelo plugin.
- PHP 8.0 ou superior, extensões DOM/libxml e mbstring e requisitos do próprio Roundcube.
- Git e sha384sum para instalar e verificar o código.
- Pastas IMAP Indesejados e Phishing, além da pasta de spam configurada no Roundcube.

A compatibilidade com versões e temas específicos do Roundcube deve ser validada em ambiente de teste.

## Reclassificação automática

O serviço revê as pastas Spam e Phishing a cada 15 minutos. Seu código-fonte é `server/review.py`, mantido neste repositório e distribuído pelo autodeploy para `/etc/dovecot/learning/review.py`, o caminho executado pelo serviço systemd `mail-docker-review`. O script roda dentro do Dovecot; os helpers de aprendizado compartilhados continuam em `/etc/dovecot/learning`.

O processo pode mover mensagens entre Spam, Phishing e Indesejados conforme o resultado da nova análise. Ele não apaga mensagens nem executa a limpeza das pastas Hide. Movimentos do usuário e a simples presença na pasta Phishing não ensinam phishing nem corrigem o modelo global. A revisão administrativa explícita e os sinais verificados continuam disponíveis.

### Reclassificação entre Hide

A cada 15 minutos, a etapa híbrida avalia `Trash.Hide`, `Indesejados.Hide` e `Spam.Hide` como origens ocultas. Casos de phishing vão primeiro para `Phishing.Hide`. Nas duas primeiras pastas, o spam identificado externamente vai para `Spam.Hide`. A revisão de `Spam.Hide` só move phishing. Uma mensagem sem indicação suficiente permanece na origem. As caixas ocultas nunca alimentam pastas visíveis por essa rotina. O [guia operacional](MODELO-ANTIPHISHING.md) detalha a prioridade, as condições e os comandos.

## Verificação na exclusão

Quando o MailFolderAccess solicita uma exclusão manual ou por idade, o hook `mailclassification_external_check` consulta o Rspamd novamente para cada mensagem de Lixeira, Spam e Indesejados. Essa consulta é independente da revisão de 15 minutos. O plugin lê a mensagem completa via IMAP sem marcar como lida. O servidor deve ter PHP cURL e acesso ao serviço interno configurado no Roundcube.

```php
$config['mailclassification_rspamd_endpoint'] = 'http://mail-rspamd-lab:11333/checkv2';
```

Use somente o endereço do verificador interno autorizado a receber as mensagens. A lista de sinais aceitos está em [external_verifier.php](external_verifier.php). O resultado de phishing externo tem prioridade sobre spam. O símbolo composto `LOCAL_PHISHING_CONFIRMED` pressupõe a regra local que exige indicação de OpenPhish, PhishTank ou Spamhaus DBL para phishing. A pontuação total, o resultado genérico `reject`, os cabeçalhos da mensagem e o aprendizado local isolado não autorizam mudança de destino.

O MailFolderAccess decide a pasta de destino. Se faltar o verificador, a consulta falhar ou a análise for incompleta, a mensagem permanece pendente na origem. O limite de entrada do verificador é 64 MiB por mensagem.

## Instalação

Identifique o diretório de instalação do Roundcube (o caminho abaixo é um exemplo):

```sh
RC=/var/www/roundcube
cd "$RC/plugins"
git clone https://github.com/c3bitar/mailclassification.git mailclassification
cd mailclassification
sha384sum -c SHA384SUMS
find . -type f \( -name '*.php' -o -name '*.inc' \) -exec php -l {} \;
```

Em caso de repositório privado, autentique-se com uma conta GitHub autorizada. Não prossiga se a verificação falhar.

Crie e assine as pastas IMAP **Indesejados** e **Phishing** em Configurações > Pastas no Roundcube, se ainda não existirem. Confira a pasta especial de Spam/Junk. O menu usa o nome IMAP de Spam definido pelo Roundcube (ou Spam como alternativa). Se o servidor usar outro identificador para Lixo Eletrônico, configure `mailfolderaccess_unwanted_folder` de acordo com o Dovecot.

No arquivo de configuração ativo, normalmente config/config.inc.php ou /etc/roundcube/config.inc.php, adicione o plugin à lista existente:

```php
$config['plugins'][] = 'mailclassification';
```

Se também usar MailSecurity, mantenha as duas entradas. Não sobrescreva a lista de plugins já habilitados. O código deve ser legível, mas não gravável, pelo usuário do processo PHP. Não use chmod 777.

## Inteligência de ameaças (opcional)

O serviço externo de investigação não acompanha este repositório. As funcionalidades de classificação e leitura protegida não dependem dele.

Por padrão, o plugin procura o cache relativo ao seu diretório, em threat-cache/. Recomenda-se usar um caminho fora do diretório público do servidor web. Configure no Roundcube:

```php
$config['mailclassification_threat_cache'] = '/var/lib/mailclassification/threat-cache';
```

Ou forneça uma variável de ambiente ao processo PHP:

```dotenv
MAILCLASSIFICATION_THREAT_CACHE=/var/lib/mailclassification/threat-cache
```

A configuração Roundcube tem prioridade. Use null (ou omita a chave) para consultar a variável de ambiente; use uma string vazia para desativar a integração. Veja [.env.example](.env.example) e [config.inc.php.dist](config.inc.php.dist). Arquivos .env não são carregados automaticamente pelo plugin.

O serviço externo deve gravar JSON de IP em <cache>/<SHA384 do IP normalizado>.json e de domínio em <cache>/domains/<SHA384 do domínio normalizado>.json, com identidade correspondente e expiração Unix futura. Consulte threat_intelligence.php para o esquema. O socket <cache>/discovery/request.sock recebe uma linha JSON com a propriedade target (IP público ou domínio). Sem o socket, cache válido ainda pode ser exibido, mas não haverá investigação nova. Não confie em resultados não verificados; a infraestrutura de um domínio não comprova a autoria de um golpe.

Monte o cache como somente leitura para o PHP sempre que possível; permita acesso ao socket apenas aos processos autorizados. Não publique o cache, mensagens ou credenciais.

## Docker

Inclua o código na imagem personalizada ou monte o diretório mailclassification em plugins/mailclassification dentro do container Roundcube. Use montagem somente leitura, persistindo config e cache separadamente.

Exemplo de fragmento do Compose (adapte os caminhos internos e o nome do serviço à sua instalação):

```yaml
services:
  roundcube:
    environment:
      MAILCLASSIFICATION_THREAT_CACHE: /var/lib/mailclassification/threat-cache
    volumes:
      - ./mailclassification:/var/www/html/plugins/mailclassification:ro
      - ./threat-cache:/var/lib/mailclassification/threat-cache:ro
```

Se não utilizar inteligência de ameaças, omita a montagem do cache e configure a variável como string vazia. Valide o Compose e recrie somente o serviço Roundcube, se necessário.

## Testes e segurança

1. Abra uma caixa com mensagens de teste e selecione uma mensagem: o menu Classificar deve ser habilitado.
2. Confira cada destino usando mensagens descartáveis, inclusive a pasta especial Spam.
3. Visualize uma mensagem HTML de teste na pasta Phishing; confira que links e imagens não são carregados diretamente pelo corpo protegido.
4. Confira o bloqueio ao tentar mover e copiar de ou para Phishing, inclusive em seleções mistas. Teste a exclusão pela moderação.
5. Confirme que e-mails de outras pastas e os demais plugins continuam funcionando.
6. Se houver cache de inteligência, teste resultados válidos, expirados e ausência do socket. Confira os logs do Roundcube e PHP.

O tratamento de anexos e outras interfaces de abertura de mensagens deve ser validado separadamente: a visualização protegida não é uma sandbox completa. Não use e-mails reais maliciosos para teste sem ambiente isolado. Mantenha o Roundcube e o PHP atualizados.

Execute também o teste CLI offline: `php threat-cache-config-test.php`.

## Atualização e remoção

Faça backup das personalizações locais e configuração. Revise o diff de novas versões e atualize com git pull --ff-only; verifique o manifesto e a sintaxe. Para desativar, retire mailclassification da lista de plugins. Remover o plugin não exclui as pastas IMAP; não apague mensagens ou o cache sem necessidade.

## Licença

[MIT](LICENSE). Componentes de terceiros permanecem sujeitos às respectivas licenças.
