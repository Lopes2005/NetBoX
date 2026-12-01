# NetBoX

Cliente P2P de partilha de ficheiros, escrito em C11 para Linux. Cada instância pode descarregar ficheiros e servir pedidos de outros clientes em simultâneo.

| Ligação | Transporte | Operações |
| --- | --- | --- |
| Cliente ↔ servidor de diretório (DS) | UDP | Sessão, publicação, listagem e localização de pares |
| Cliente ↔ DS | TCP | Consulta de versões (`VRS`/`RVR`) |
| Cliente ↔ cliente | TCP | Transferência direta (`GET`/`RGT`) |

O DS guarda os anúncios. Na transferência, o recetor lê o cabeçalho, recebe o número de bytes indicado e valida o terminador da mensagem.

## Compilar

Requisitos de compilação em Linux ou WSL — `gcc` e `make`.

```sh
git clone https://github.com/Lopes2005/NetBoX.git
cd NetBoX
make
```

| Opção | Valor |
| --- | --- |
| `-m` | Porto TCP local anunciado ao DS. É obrigatório. |
| `-n` | Endereço IPv4 do DS. Por omissão, `193.136.138.142`. |
| `-p` | Porto UDP e TCP do DS. Por omissão, `59000`. |

## Publicar e descarregar

O exemplo parte da pasta `NetBoX` em dois terminais. Usa o mesmo DS nas duas instâncias. O recetor tem de conseguir ligar-se ao endereço e porto anunciados pelo publicador.

1. **Publicador.** Num terminal, cria um ficheiro de exemplo e arranca o cliente no porto `58010`.

   ```sh
   mkdir -p demo/publicador
   cd demo/publicador
   printf '%s\n' 'Olá, NetBoX!' > demo.txt
   ../../user -m 58010
   ```

   No prompt `>`, substitui `UID` e `PASSWORD` pelas tuas credenciais. Mantém o processo aberto.

   ```text
   login UID PASSWORD
   publish demo.txt notas
   ```

2. **Recetor.** No outro terminal, arranca o cliente num diretório separado e no porto `58011`.

   ```sh
   mkdir -p demo/recetor
   cd demo/recetor
   ../../user -m 58011
   ```

   No prompt `>`, usa `versions` para identificar um publicador marcado como `AVL` (disponível) e usa esse `UID` em `where`.

   ```text
   list
   versions demo.txt
   where demo.txt UID
   get demo.txt
   ```

O recetor pode consultar e descarregar sem iniciar sessão. `get` guarda no diretório de trabalho e recusa substituir um ficheiro existente. Se saltares `where`, `get` tenta o primeiro publicador marcado como disponível.

`remove demo.txt` retira o anúncio e preserva o ficheiro local. Usa `logout` antes de `exit`. `unregister` elimina o registo do utilizador no DS. Volta a publicar os ficheiros após reiniciar o publicador.
