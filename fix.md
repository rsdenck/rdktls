# Problema identificado no rdktls
- analisar e identificar!
# Problema 1: validação TLS
Bug provável

rdktls scan --engine openssl retorna Verified: no, mas o OpenSSL independente retorna Verification: OK e Verify return code: 0 (ok).

Correção: revisar a execução do s_client e o parser de validação. Não assumir que a ausência de um campo específico significa certificado inválido.


# Problema 2: detecção de PQC
Detecção incompleta

rdktls engines informa openssl PQC no, embora o OpenSSL 3.5.8 reconheça ML-KEM e tenha negociado X25519MLKEM768.

Correção: revisar a detecção de capacidades do engine OpenSSL, distinguindo suporte da biblioteca, disponibilidade do grupo TLS e negociação efetiva.


# Problema 3: diagnóstico
Funcionalidade incompleta

--debug não apresenta detalhes adicionais.

Correção: propagar a opção para o engine e capturar saída de diagnóstico, erros e código de retorno do processo OpenSSL.

