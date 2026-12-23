# Modelo interno de detecção de phishing

## Objetivo e estado

O MailClassification compara a identidade declarada pelo remetente, os dados de autenticação validados na entrega, a aparência da mensagem, a semelhança com campanhas anteriores, os anexos e a inteligência externa. O objetivo é detectar variações de campanhas conhecidas e evitar que uma fatura legítima ou um aviso governamental seja tratado como golpe por causa de uma palavra ou de um domínio.

**A revisão automática roda a cada 15 minutos.** O analisador lê as caixas e calcula a pontuação. O Dovecot confere a identidade da conta, a pasta, o conteúdo, os sinais atuais do Rspamd, o antivírus e o UID antes de executar a decisão. A entrega inicial continua independente. A revisão não apaga nem recupera mensagens.

## Responsabilidades

| Componente | Função |
|---|---|
| MailClassification | Classificação manual, revisão atual, modelo experimental e avaliação de campanhas |
| MailFolderAccess | Controle de acesso, retenção, movimentação e recuperação das Hide |
| MailSecurity | Verificação da evidência assinada sobre SPF, DKIM e DMARC na entrega |
| Dovecot e Sieve | Entrega e regras atuais das caixas |
| Rspamd | Detecções externas e heurísticas locais, incluindo PhishTank, OpenPhish, Pyzor e Fuzzy |
| Observador | Treino reproduzível, histórico por conta e registro das evidências e sugestões |
| Processador de anexos | Leitura estática de PDF, OCR e QR Code em ambiente sem rede e sem caixas montadas |

### Movimentação automática

Os dois serviços usam o mesmo executor em `server/review.py` e uma trava comum. A revisão anterior continua em Spam e Phishing. A etapa híbrida recebe apenas as propostas recém-calculadas para contas ativas. Um registro de observação antigo nunca dispara uma operação. O destino pertence sempre à mesma conta.

| Origem | Regra da etapa híbrida | Destino |
|---|---|---|
| Caixa de entrada, Spam ou Lixo Eletrônico | Alto risco a partir de 80 pontos, após nova consulta | Phishing |
| Trash.Hide, Indesejados.Hide ou Spam.Hide | Phishing externo, caso revisado como phishing ou alto risco interno | Phishing.Hide |
| Trash.Hide ou Indesejados.Hide | Sem decisão de phishing e com indicador externo de spam | Spam.Hide |

Quando faltam sinais recentes nas pastas visíveis, a partir de 60 pontos a mensagem pode passar por nova consulta. O limiar de movimentação continua em 80. O cálculo remove os pontos antigos de Pyzor, Fuzzy e heurísticas do Rspamd antes de somar os sinais atuais. O modelo preserva as amostras reservadas e as correções explícitas.

A regra das Hide examina todas as mensagens elegíveis das três origens, independentemente da idade. Ela resolve os casos de phishing antes de executar as movimentações de spam. Uma indicação genérica de spam, Bayes isolado ou a ação de rejeição do servidor não bastam. A lista de indicadores externos acompanha `external_verifier.php`. O modelo usado em cada origem exclui do ajuste os exemplos da própria pasta. De `Spam.Hide` só é possível avançar para `Phishing.Hide`. A rotina automática nunca retira mensagens de `Phishing.Hide`. Mensagens sem decisão, com erro de leitura, verificação indisponível ou conteúdo alterado ficam na origem.

O executor confere o conteúdo no destino e grava a origem, o destino, o motivo e a rodada em `movement_history`. A movimentação automática não vira uma denúncia de phishing. A rotina de exclusão do MailFolderAccess continua separada. Não há caminho automático de uma Hide para uma pasta visível.

### Intervenção manual

O menu do Roundcube oferece apenas Spam e Lixo Eletrônico. O webmail protege Phishing contra transferência, cópia, importação e alteração manual. Apagar continua passando pela moderação e a recuperação exige a autenticação administrativa. O registro de movimentações IMAP não modifica o aprendizado global de phishing. A política IMAP externa da instalação restringe a inserção e a retirada em Phishing. A rede interna do webmail usa os controles de moderação. Consulte as [permissões de pastas do Dovecot](https://doc.dovecot.org/2.3/configuration_manual/acl/).

## Mecanismos

1. **Identidade da marca.** O arquivo `server/observer/policy.toml` relaciona nomes de bancos e órgãos públicos a domínios de referência. A análise compara o nome exibido e o assunto com o domínio do From. A biblioteca libpsl distingue o domínio registrável de subdomínios usados para simular uma marca. Há também comparação do Reply-To e identificação de provedores gratuitos. A lista é configurável e não representa autorização automática de entrega.
2. **Autenticação.** O observador usa o verificador existente do MailSecurity para conferir a assinatura, o destinatário e a integridade da mensagem. Quando não há evidência válida, o estado é desconhecido. Um cabeçalho escrito pelo remetente não autoriza a atribuição de pontos de autenticação.
3. **Conteúdo e campanhas.** O classificador normaliza texto, URLs, endereços e números variáveis. Compara vetores TF-IDF de sequências de 3 a 5 caracteres e sequências de 3 a 5 tags HTML pela similaridade de cosseno. Verifica também formulários de senha e divergências entre o texto de um link e o site de destino.
4. **Aprendizado supervisionado.** Uma regressão logística local combina TF-IDF com características de conteúdo e autenticação. Dá menos peso a rótulos inferidos pela pasta. Conta, pasta e endereço literal do remetente não entram no vetor do modelo. As estimativas das classes são experimentais.
5. **PDF, OCR e QR Code.** Poppler extrai texto, links e imagens das duas primeiras páginas. Tesseract lê português e inglês. ZBar lê QR Codes. O serviço procura solicitações de pagamento, PIX, login e credenciais. Não abre destinos, executa anexos, envia formulários nem tenta descobrir senhas. A presença de uma instrução de senha no e-mail não comprova que o arquivo esteja cifrado.
6. **Histórico.** Por caixa, o observador considera até 180 dias anteriores à chegada da mensagem. Ele usa contatos autenticados na entrada ou revisados como legítimos, sem contar a mensagem atual. Uma mudança de domínio para a mesma identidade pode aumentar a suspeita. O primeiro contato isolado não soma pontos.
7. **Serviços externos.** A rotina lê o resultado do Rspamd associado ao conteúdo exato, por até seis horas. O teste dirigido faz nova consulta ao verificador interno já utilizado pelo servidor. Falhas, evidência antiga e ausência de resultado são registradas. O módulo experimental não envia denúncias nem submete o corpo da mensagem a novos serviços públicos.

## Pontuação experimental

Os pontos representam evidências acumuladas. Não são uma probabilidade de fraude.

| Evidência | Pontos |
|---|---:|
| Marca no nome ou no assunto com domínio divergente | +30 |
| Marca em documento de pagamento com domínio divergente, sem acumular com a linha anterior | +15 |
| Reply-To em outro domínio gratuito | +20 |
| Outro domínio divergente no Reply-To, sem acumular com a linha anterior | +5 |
| SPF com falha ou softfail | +10 |
| DKIM e DMARC ausentes, conforme a evidência assinada | +5 |
| DMARC com falha | +10 |
| PDF e instrução de senha baseada em CPF ou CNPJ | +10 |
| Pyzor | +10 |
| Fuzzy Denied | +10 |
| Heurística local de phishing do Rspamd | +20 |
| Formulário de senha ou link divergente | +20 |
| Solicitação sensível com QR de URL, PIX ou link externo em documento | +10 |
| Similaridade com texto de phishing de pelo menos 0,72 | +20 |
| Similaridade HTML de pelo menos 0,84 e textual de pelo menos 0,32 | +10 |
| Estimativa logística de phishing de pelo menos 0,70 | +10 |
| Mudança de domínio após três mensagens com a mesma identidade e sem histórico do novo domínio | +5 |
| Domínio já visto em três mensagens autenticadas, autenticação atual válida e sem divergência de marca | −10 |

A similaridade precisa superar a de outras classes por pelo menos 0,12. A soma fica entre 0 e 100. Um indicador externo específico de phishing reconhecido pelo servidor leva a 100 e aparece em campo separado. Uma pontuação alta de spam por si só não comprova phishing.

| Faixa | Interpretação |
|---|---|
| 0 a 29 | Evidências insuficientes |
| 30 a 59 | Revisão recomendada |
| 60 a 79 | Phishing provável |
| 80 a 100 | Alto risco de phishing |

**Exemplo de fatura suspeita.** A marca divergente soma 30, o Reply-To gratuito divergente soma 20, o SPF em softfail soma 10, a ausência de DKIM e DMARC soma 5, o PDF com instrução de senha soma 10, o Pyzor soma 10 e o Fuzzy Denied soma 10. O total é 95. A interface operacional deve distinguir os indícios locais da confirmação externa.

## Treino, correções e retenção

| Origem | Uso |
|---|---|
| Phishing.Hide | Positivos com marcação ativa `confirmed` ou `reported` no modelo anterior, ou com revisão administrativa explícita |
| Spam.Hide | Exemplos de spam com peso 0,5, excluindo conflitos com phishing conhecido |
| Indesejados.Hide | Exemplos de lixo eletrônico com peso 0,35 e a mesma proteção contra conflitos |
| Trash.Hide | Passa pela revisão periódica sem receber rótulo automático de treino |
| Caixa de entrada | Histórico autenticado e grupo de controle. A autenticação sozinha não rotula uma mensagem como legítima |
| Mensagem recuperada | Só modifica o treino após classificação explícita do administrador |

O treinamento percorre as pastas das contas de produção. Ele recompõe o modelo em memória a cada rodada. Agrupa cópias com o mesmo corpo normalizado e retira conflitos de classificação sem revisão. Rótulos manuais têm prioridade. As avaliações do próprio modelo nunca viram rótulo de treino. A reserva de uma mensagem exclui do ajuste seu conteúdo, cópias normalizadas e campanhas muito próximas.

O novo serviço não expurga mensagens. A revisão ou a expiração de uma marcação no modelo anterior não apaga uma mensagem da Hide. A confirmação de senha para recuperar mensagens e as regras de moderação continuam no MailFolderAccess.

## Validação contínua

- Medir separadamente a regressão logística, o limiar de revisão e o de alto risco. O agrupamento por campanha usa similaridade textual de pelo menos 0,80. A validação utiliza até cinco grupos de teste sucessivos e recalcula o vocabulário somente com o treino de cada rodada.
- Registrar verdadeiros e falsos positivos, verdadeiros e falsos negativos, precisão e proporção de phishing detectado. Sem positivos previstos, a precisão é indefinida. Reconhecer mensagens usadas no treino não mede a detecção de golpes novos.
- Revisar manualmente exemplos legítimos de bancos e órgãos públicos, além de mensagens de spam comum. Acompanhar separadamente os controles autenticados e reservar campanhas futuras para um teste independente. Nunca liberar um domínio inteiro com base no sufixo.
- Acompanhar falsos positivos e casos perdidos. A operação foi autorizada com a base ainda em validação. O limiar de 80 pontos tem cobertura limitada e faltam exemplos legítimos revisados. A estimativa logística isolada não é critério de movimentação.

## Operação no servidor

A instalação usa Docker, systemd e as montagens da infraestrutura de produção. O observador roda com UID 5000, sem rede, com as mensagens e os modelos de entrega em leitura. Um segundo contêiner recebe anexos individuais por socket Unix. Os processos têm limites de CPU, memória e tempo. O serviço ignora mensagens acima de 16 MiB e limita cada análise a 80 partes MIME, cinco anexos selecionados de até 8 MiB cada e duas páginas de PDF. O orçamento para novas leituras de anexos é de seis minutos por ciclo. Falhas e cortes ficam indicados no relatório.

A base `/opt/mail-docker/mailclassification-observer/data/observer.sqlite3` armazena identificadores por hash, rótulos, histórico, evidências categóricas, resultados e métricas. Não armazena os corpos, senhas, textos extraídos, URLs, imagens ou conteúdos de QR Code. O acesso à base e aos comandos é administrativo.

O autodeploy instala `server/review.py`. O administrador instala `server/movement-register.py` no diretório de aprendizado do Dovecot com as permissões do registro anterior. O instalador confere os dois arquivos dentro do contêiner e o manifesto do observador, compila a imagem, preserva a versão anterior, ativa o agendamento e executa uma rodada. O deploy do observador é separado do autodeploy do Roundcube.

```sh
bash server/install-observer "$(git rev-parse HEAD)"
systemctl status mailclassification-observe.timer
journalctl -u mailclassification-observe.service -n 10 --no-pager
```

Os comandos abaixo usam identificadores ilustrativos. Consulte o UID IMAP atual da mensagem. Execute `reserve` antes do treinamento para separar uma amostra de avaliação. O comando `test` também exclui a amostra do ajuste dessa execução. O comando `feedback` registra a decisão do administrador na base experimental. Use `legitimate`, `phishing`, `spam`, `unwanted` ou `withdraw`. A reserva bloqueia o uso da mensagem para treino.

```sh
observador=/opt/mail-docker/mailclassification-observer/current/launch
bash "$observador" reserve conta@example.org Spam 123
bash "$observador" test conta@example.org Spam 123
bash "$observador" feedback conta@example.org INBOX 456 legitimate
```

O comando `bash "$observador" plan` simula a rodada e informa as rotas, sem movimentar mensagens. Sem argumento, o comando apenas observa. A opção `apply` executa a revisão. Use `apply-hide` para limitar as movimentações da rodada às Hide. O instalador aceita `--hide-only` após o commit para aplicar esse limite apenas na primeira execução. Para suspender novas rodadas da etapa híbrida sem interromper a entrega ou a revisão anterior, execute `systemctl disable --now mailclassification-observe.timer`. A versão anterior permanece em `/opt/mail-docker/mailclassification-observer/previous`. A suspensão não desfaz movimentações anteriores. Para corrigir uma classificação, consulte o histórico e use a revisão administrativa. Qualquer recuperação de uma Hide segue o fluxo com senha.

## Testes locais

```sh
docker build --target tests -t mailclassification-tests:local -f server/observer/Dockerfile server/observer
docker run --rm --read-only --network none --tmpfs /tmp:size=96m,mode=1777 \
    -v "$PWD/tests:/src/tests:ro" -v "$PWD/server/observer:/src/server/observer:ro" \
    -w /src mailclassification-tests:local tests/test_observer.py -v
```

## Referências técnicas

- [Rspamd e campanhas semelhantes](https://docs.rspamd.com/modules/fuzzy_check/)
- [Detecção de phishing no Rspamd](https://docs.rspamd.com/modules/phishing/)
- [Extração de características textuais no scikit-learn](https://scikit-learn.org/stable/modules/feature_extraction.html)
- [Validação cruzada por grupos](https://scikit-learn.org/stable/modules/cross_validation.html)
- [Proteção contra falsificação de identidade no Microsoft Defender](https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-policies-about)
