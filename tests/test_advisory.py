import hashlib
import hmac
import json

import jwt
from jwt.exceptions import InvalidKeyError
from jwt.utils import base64url_encode, force_bytes

import pytest

from .test_api_jws import has_crypto
from .utils import key_path

priv_key_bytes = b'''-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIIbBhdo2ah7X32i50GOzrCr4acZTe6BezUdRIixjTAdL
-----END PRIVATE KEY-----'''

pub_key_bytes = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPL1I9oiq+B8crkmuV4YViiUnhdLjCp3hvy1bNGuGfNL'

ssh_priv_key_bytes = b"""-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIOWc7RbaNswMtNtc+n6WZDlUblMr2FBPo79fcGXsJlGQoAoGCCqGSM49
AwEHoUQDQgAElcy2RSSSgn2RA/xCGko79N+7FwoLZr3Z0ij/ENjow2XpUDwwKEKk
Ak3TDXC9U8nipMlGcY7sDpXp2XyhHEM+Rw==
-----END EC PRIVATE KEY-----"""

ssh_key_bytes = (
    b'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJXMtkUkkoJ9'
    b'kQP8QhpKO/TfuxcKC2a92dIo/xDY6MNl6VA8MChCpAJN0w1wvVPJ4qTJRnGO7A6V6dl8oRxDPkc='
)


class TestAdvisory:
    @pytest.mark.skipif(not has_crypto, reason='Not supported without cryptography library')
    def test_ghsa_ffqj_6fqr_9h24(self):
        # Generate ed25519 private key
        # private_key = ed25519.Ed25519PrivateKey.generate()

        # Get private key bytes as they would be stored in a file
        # priv_key_bytes = private_key.private_bytes(
        #     encoding=serialization.Encoding.PEM,
        #     format=serialization.PrivateFormat.PKCS8,
        #     encryption_algorithm=serialization.NoEncryption(),
        # )

        # Get public key bytes as they would be stored in a file
        # pub_key_bytes = private_key.public_key().public_bytes(
        #     encoding=serialization.Encoding.OpenSSH,
        #     format=serialization.PublicFormat.OpenSSH,
        # )

        # Using HMAC with the public key to trick the receiver to think that the
        # public key is a HMAC secret
        encoded_bad = (
            'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJ0ZXN0IjoxMjM0fQ.'
            '6ulDpqSlbHmQ8bZXhZRLFko9SwcHrghCwh8d-exJEE4'
        )

        # The forged HMAC token must not be validated with the ssh-ed25519
        # public key used as HMAC secret
        with pytest.raises(InvalidKeyError):
            jwt.decode(
                encoded_bad,
                pub_key_bytes,
                algorithms=jwt.algorithms.get_default_algorithms(),
            )

        # HMAC specifies illegal strings for the HMAC secret in jwt/algorithms.py
        #
        #        invalid_strings = [
        #            b"-----BEGIN PUBLIC KEY-----",
        #            b"-----BEGIN CERTIFICATE-----",
        #            b"-----BEGIN RSA PUBLIC KEY-----",
        #            b"ssh-rsa",
        #        ]
        #
        # However, ECAlgorithm accepts ecdsa-sha2-* OpenSSH public keys in
        # jwt/algorithms.py:
        #
        #                    if key.startswith(b'ecdsa-sha2-'):
        #                        key = load_ssh_public_key(key, backend=default_backend())
        #
        # These should most likely made to match each other to prevent this behavior

        # POC for the ecdsa-sha2-nistp256 format.
        # openssl ecparam -genkey -name prime256v1 -noout -out ec256-key-priv.pem
        # openssl ec -in ec256-key-priv.pem -pubout > ec256-key-pub.pem
        # ssh-keygen -y -f ec256-key-priv.pem > ec256-key-ssh.pub

        # Making a good jwt token that should work by signing it with the private key
        # encoded_good = jwt.encode({"test": 1234}, ssh_priv_key_bytes, algorithm="ES256")
        encoded_good = (
            'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0ZXN0IjoxMjM0fQ.'
            'NX42mS8cNqYoL3FOW9ZcKw8Nfq2mb6GqJVADeMA1-kyHAclilYo_edhdM_5eav9tBRQTlL0XMeu_WFE_mz3OXg'
        )

        # Using HMAC with the ssh public key to trick the receiver to think that the public key is a HMAC secret
        # encoded_bad = jwt.encode({"test": 1234}, ssh_key_bytes, algorithm="HS256")
        encoded_bad = (
            'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0ZXN0IjoxMjM0fQ.'
            '5eYfbrbeGYmWfypQ6rMWXNZ8bdHcqKng5GPr9MJZITU'
        )

        # The legitimately signed token is still validated
        assert jwt.decode(
            encoded_good,
            ssh_key_bytes,
            algorithms=jwt.algorithms.get_default_algorithms()
        ) == {'test': 1234}

        # The forged HMAC token is rejected
        with pytest.raises(InvalidKeyError):
            jwt.decode(
                encoded_bad,
                ssh_key_bytes,
                algorithms=jwt.algorithms.get_default_algorithms()
            )

    @pytest.mark.parametrize('container', ['jwk', 'jwks'])
    def test_hmac_jwk_key_confusion(self, container):
        # CVE-2026-48526: a verifier configured with a public JWK / JWKS (as
        # JSON text) must not accept an HS256 token forged by using that
        # public JSON text as the HMAC secret.
        with open(key_path('jwk_rsa_pub.json'), 'r') as keyfile:
            public_key = keyfile.read()
        if container == 'jwks':
            public_key = json.dumps({'keys': [json.loads(public_key)]})

        signing_input = b'.'.join([
            base64url_encode(b'{"typ":"JWT","alg":"HS256"}'),
            base64url_encode(b'{"sub":"attacker"}'),
        ])
        signature = hmac.new(
            force_bytes(public_key), signing_input, hashlib.sha256
        ).digest()
        encoded_bad = b'.'.join([signing_input, base64url_encode(signature)])

        with pytest.raises(InvalidKeyError, match='looks like a JWK'):
            jwt.decode(
                encoded_bad,
                public_key,
                algorithms=['HS256', 'RS256'],
            )
