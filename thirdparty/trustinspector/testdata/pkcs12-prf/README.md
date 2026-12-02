# PKCS#12 stores with PBKDF2 pseudo-random functions

Both stores hold one certificate (`good-rsa` of the nonconformant lab, no key) under the password `changeit`.

`keytool-pbes2-hmacsha1.p12` was written by JDK 26 keytool:

    keytool -importcert -noprompt -alias a -file good-rsa.crt -storetype PKCS12 \
      -keystore keytool-pbes2-hmacsha1.p12 -storepass changeit \
      -J-Dkeystore.pkcs12.certProtectionAlgorithm=PBEWithHmacSHA1AndAES_256

Its PBKDF2 parameters leave the `prf` field out, which is the DER encoding of the RFC 8018 default (hmacWithSHA1).

`openssl-pbes2-aes256-sha1mac.p12` was written by OpenSSL 3.5.9:

    openssl pkcs12 -export -nokeys -in good-rsa.crt -certpbe AES-256-CBC -macalg sha1 \
      -passout pass:changeit -out openssl-pbes2-aes256-sha1mac.p12

OpenSSL 3.5.9 and 4.1.0 both write `prf` explicitly (hmacWithSHA256) whatever `-macalg` says, so this store does not carry the default encoding. It is kept as the control that the explicit form still reads. OpenSSL's `pkcs12` command has no option that writes the default PRF.
