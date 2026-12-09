import Foundation
@testable import Gate425

/// PEM fixtures generated. Test keys only; not a cluster credential.
enum KubernetesFixtures {
    static let caPEM = """
    -----BEGIN CERTIFICATE-----
    MIIBaDCCAQ6gAwIBAgIUbfrLFjFiOKfnb75HMp/7M4ChwFwwCgYIKoZIzj0EAwIw
    GjEYMBYGA1UEAwwPZ2F0ZTQyNS10ZXN0LWNhMB4XDTI2MTIwMzExMzcwMloXDTM2
    MTEzMDExMzcwMlowGjEYMBYGA1UEAwwPZ2F0ZTQyNS10ZXN0LWNhMFkwEwYHKoZI
    zj0CAQYIKoZIzj0DAQcDQgAEVxT29BnIiTXdc1E6y5D/+7daq/m7LAEXVEVjpr15
    QP0NROOlZP7fIQMunm9+7xb9GDynQZoGID2GXtf/sNX056MyMDAwHQYDVR0OBBYE
    FOcN9sqYEsGZI7Zii+NZ6VA/GA0jMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
    AwIDSAAwRQIgMkNAGUaASoWVyhAMFc2xIi5s74FMxU7xvTomoD0agn0CIQDiws5o
    LDwh71zuXeWEpRuUC9gGvDqsBFy6XPnMpkr4Ug==
    -----END CERTIFICATE-----
    """

    static let leafPEM = """
    -----BEGIN CERTIFICATE-----
    MIIBejCCASCgAwIBAgIUE3tf1dCwTTpDgnCQTnNway3d8+owCgYIKoZIzj0EAwIw
    GjEYMBYGA1UEAwwPZ2F0ZTQyNS10ZXN0LWNhMB4XDTI2MTIwMzExMzcwMloXDTM2
    MTEzMDExMzcwMlowHDEaMBgGA1UEAwwRZ2F0ZTQyNS10ZXN0LWxlYWYwWTATBgcq
    hkjOPQIBBggqhkjOPQMBBwNCAAR8YGcsTUU8B7HD1wp5QuYexzXA5VBTRSimxQ2Y
    aKaUaH1lSJrTH6qsDoadBBnPd+gKd4+mKcaA6y9nszkThbeso0IwQDAdBgNVHQ4E
    FgQUQaEMUwf/BbnX8j9h4GsoiFJfXNMwHwYDVR0jBBgwFoAU5w32ypgSwZkjtmKL
    41npUD8YDSMwCgYIKoZIzj0EAwIDSAAwRQIgfXLJ/jGjfmGTTTzXyyYJbtEk2ibf
    DwthdOVBPdXHA2QCIQCbRX259x+ume9+JnVwBfD1VVdoIsEEJNJ5p+jKgBZ7KA==
    -----END CERTIFICATE-----
    """

    static let otherPEM = """
    -----BEGIN CERTIFICATE-----
    MIIBbzCCARSgAwIBAgIUKbtCqUYD5cmTBSbiQxZ18wap8kowCgYIKoZIzj0EAwIw
    HTEbMBkGA1UEAwwSZ2F0ZTQyNS10ZXN0LW90aGVyMB4XDTI2MTIwMzExMzcwMloX
    DTM2MTEzMDExMzcwMlowHTEbMBkGA1UEAwwSZ2F0ZTQyNS10ZXN0LW90aGVyMFkw
    EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETceHwP46QQovCAcD/adKqp11XOGhd2iK
    jaybnA38364IMDqZkBn6SCj0Ee1MSOdUcgsODzS1wK6+LnB0AavCAqMyMDAwHQYD
    VR0OBBYEFDBmIIARkLsPSyDCuWygi82M4O0oMA8GA1UdEwEB/wQFMAMBAf8wCgYI
    KoZIzj0EAwIDSQAwRgIhAMJbqTqnWXs3TDwklM3mTEYJVtVw0WxLna7uJviJoaYb
    AiEA1Q3kP4p/i9Owa/CCU/nRWyPkH94gtnrKAqt/YoAb+5Y=
    -----END CERTIFICATE-----
    """

    static let ecSEC1 = """
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEIP0CVsXMUxTmxZ/aU9lBHReoS+4xuCARlZT9qCMD738ioAoGCCqGSM49
    AwEHoUQDQgAEVxT29BnIiTXdc1E6y5D/+7daq/m7LAEXVEVjpr15QP0NROOlZP7f
    IQMunm9+7xb9GDynQZoGID2GXtf/sNX05w==
    -----END EC PRIVATE KEY-----
    """

    static let ecPKCS8 = """
    -----BEGIN PRIVATE KEY-----
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/QJWxcxTFObFn9pT
    2UEdF6hL7jG4IBGVlP2oIwPvfyKhRANCAARXFPb0GciJNd1zUTrLkP/7t1qr+bss
    ARdURWOmvXlA/Q1E46Vk/t8hAy6eb37vFv0YPKdBmgYgPYZe1/+w1fTn
    -----END PRIVATE KEY-----
    """

    static let ec384SEC1 = """
    -----BEGIN EC PRIVATE KEY-----
    MIGkAgEBBDCUD8i2Jima6sqckVgUIt2gzIHZ66U7Dj2HZB5A9b4atWiDRBloWZET
    DvmBXd9RpvigBwYFK4EEACKhZANiAAS8Ps3tGyxB1QQ//G3tJ0fuFyn9vz/ZOw+9
    1XD4htQS2n+RHX4ueujC1YmnggFt/+pMK/JD4lP/VCq4I+iBsr0e7oryV3/cYaPD
    D39+1jJlCzNhLvt0tqdyCuqGiX9H7NY=
    -----END EC PRIVATE KEY-----
    """

    static let rsaPKCS1 = """
    -----BEGIN RSA PRIVATE KEY-----
    MIIEpAIBAAKCAQEAzehyzbkAnz+jTUKLLP7mF8Tr3AST4r+xxrCRJdxfkabaWrmr
    rsptzHqNnTqlbOVknKKQDveDfhwVES1OKiuOphKm0bBFAk15Q4vcoXjAGn+3yBaO
    8KjUiHKp1g5zSdvKG84Nb2H1HwsfDOBaCkExVvkhb7Z00g9IqM3sZtTNruqjv1/T
    byPmieiiJTz1WCADQCiQH6mA3Gp9FoWogWZfGN5U0z4ABdvapN1W7hhJVNX7PAhg
    GS8/ayG8KOBDSzJUhdeddCpDXbXzkVbcazuGVswBX/03BnHU1gqt1BvSLm9mhKeT
    yFbEruNM0e5ldHjsyGJsfjX2oiN1qgfCVitLUwIDAQABAoIBAFV5AsLj4163l22Y
    TFaSvuep/jA4FD1hToYIQFBDkMZQyT406Y/mhrqFOujD8exosqGUl5Em7IX6WUJm
    mJZHu3CzuFy9u3+vskE4Ow8qJTA6yQq9VnuO0Z6MXnS1TeUgX96343rTYmGPB8Yc
    ETRFiJouU1NgnVCfOI2d4V50QqczDxs3wRU2e+KOEhk83QVvSsevi0eIMIW/ZeU0
    DsQfSd7uGW3JVPk2svXqr0fmXXsKGIwxszxKYaHvxKJzzP06C3PEhP3cEd8A3S0V
    zzsBUqk+5VJUIueF60iclSzQAgY387Gp5UJRXRxORkd7TM1UeNBf3NfcU4PYoYER
    I9jRHxUCgYEA+akIBL39P0ysoCDuS9sOOTILPUg5sxDXIWonB8msKs7x5rvEWDG3
    i+BgGqq8nmEHuJ3WvgcnBbnYknYRZGtWgBuQhEJC5q4JV/IM/2cdXVmKcYBft/QC
    v5q53WTmwhLobTfUb03J1R5RXFvquzSLsp7SyRESmtZsVGQusrx/yx8CgYEA0yL/
    D8TC4DyIpKaKJDy5aBXubtALmUlu5Ztw7R4SgBOW3BHjRyvaTd4mQ6/dpbw82lYD
    56PjpgsaOpLXm8i7mR0g3yibG+VxJKKkthLc9IlAUIRkn6Ok/bq7LNHyZdi0oNae
    G3doB5ZfX2x7JM6aBoZ4mteUgN2bhGJNkczhbU0CgYEAkUj2a5wMVdvO0ViYk/gk
    LNCcjcsMGNKB/uYBVJzd3gOT7gvy1MgJ4hJumtYk8Z3RmnPv1aHf6YsfJwwiTufP
    7Lkdvnm46Pj6Yv1u5uogwoQq9qYYDbqoJsxpwRbI2sOaEoTc0PDZtXXxLugmj06i
    xQ176JpQ015YqDusmULss00CgYEAuXuXI10x7hh/2lXMKgWGxB/wNT1j0ygl2mRy
    En1Gt2l+MJsuVUn7IEk2yGPpjj4OH6lNCOR7i1VZl3eFHoB7/gkO5b0gdqNcgFi5
    5pIvtkwVSibk1zHGMnknEjrmff6gwGOKxophw7ig1I3SqQUvXugnb7BP792/T8+k
    YZ/hskkCgYAG8eKfj3H+G8qfQ+pVyHbLv6JxViqg7k7JFEfyC4PpTFAliB2vJGwP
    WUCXBYyqCkXnNhEPnKCCcRcOGoyZuH74r7ELHKjlLuf6lD9KDPc3kGlEqw0CF2Pq
    OZO7YIwQeGUU5ROzY7qJ97MwyvDMlY5i7tDLkjm8/z8HZsXSuW/S/Q==
    -----END RSA PRIVATE KEY-----
    """

    static let rsaPKCS8 = """
    -----BEGIN PRIVATE KEY-----
    MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDN6HLNuQCfP6NN
    Qoss/uYXxOvcBJPiv7HGsJEl3F+Rptpauauuym3Meo2dOqVs5WScopAO94N+HBUR
    LU4qK46mEqbRsEUCTXlDi9yheMAaf7fIFo7wqNSIcqnWDnNJ28obzg1vYfUfCx8M
    4FoKQTFW+SFvtnTSD0iozexm1M2u6qO/X9NvI+aJ6KIlPPVYIANAKJAfqYDcan0W
    haiBZl8Y3lTTPgAF29qk3VbuGElU1fs8CGAZLz9rIbwo4ENLMlSF1510KkNdtfOR
    VtxrO4ZWzAFf/TcGcdTWCq3UG9Iub2aEp5PIVsSu40zR7mV0eOzIYmx+NfaiI3Wq
    B8JWK0tTAgMBAAECggEAVXkCwuPjXreXbZhMVpK+56n+MDgUPWFOhghAUEOQxlDJ
    PjTpj+aGuoU66MPx7GiyoZSXkSbshfpZQmaYlke7cLO4XL27f6+yQTg7DyolMDrJ
    Cr1We47RnoxedLVN5SBf3rfjetNiYY8HxhwRNEWImi5TU2CdUJ84jZ3hXnRCpzMP
    GzfBFTZ74o4SGTzdBW9Kx6+LR4gwhb9l5TQOxB9J3u4ZbclU+Tay9eqvR+ZdewoY
    jDGzPEphoe/EonPM/ToLc8SE/dwR3wDdLRXPOwFSqT7lUlQi54XrSJyVLNACBjfz
    sanlQlFdHE5GR3tMzVR40F/c19xTg9ihgREj2NEfFQKBgQD5qQgEvf0/TKygIO5L
    2w45Mgs9SDmzENchaicHyawqzvHmu8RYMbeL4GAaqryeYQe4nda+BycFudiSdhFk
    a1aAG5CEQkLmrglX8gz/Zx1dWYpxgF+39AK/mrndZObCEuhtN9RvTcnVHlFcW+q7
    NIuyntLJERKa1mxUZC6yvH/LHwKBgQDTIv8PxMLgPIikpookPLloFe5u0AuZSW7l
    m3DtHhKAE5bcEeNHK9pN3iZDr92lvDzaVgPno+OmCxo6ktebyLuZHSDfKJsb5XEk
    oqS2Etz0iUBQhGSfo6T9urss0fJl2LSg1p4bd2gHll9fbHskzpoGhnia15SA3ZuE
    Yk2RzOFtTQKBgQCRSPZrnAxV287RWJiT+CQs0JyNywwY0oH+5gFUnN3eA5PuC/LU
    yAniEm6a1iTxndGac+/Vod/pix8nDCJO58/suR2+ebjo+Ppi/W7m6iDChCr2phgN
    uqgmzGnBFsjaw5oShNzQ8Nm1dfEu6CaPTqLFDXvomlDTXlioO6yZQuyzTQKBgQC5
    e5cjXTHuGH/aVcwqBYbEH/A1PWPTKCXaZHISfUa3aX4wmy5VSfsgSTbIY+mOPg4f
    qU0I5HuLVVmXd4UegHv+CQ7lvSB2o1yAWLnmki+2TBVKJuTXMcYyeScSOuZ9/qDA
    Y4rGimHDuKDUjdKpBS9e6CdvsE/v3b9Pz6Rhn+GySQKBgAbx4p+Pcf4byp9D6lXI
    dsu/onFWKqDuTskUR/ILg+lMUCWIHa8kbA9ZQJcFjKoKRec2EQ+coIJxFw4ajJm4
    fvivsQscqOUu5/qUP0oM9zeQaUSrDQIXY+o5k7tgjBB4ZRTlE7Njuon3szDK8MyV
    jmLu0MuSObz/PwdmxdK5b9L9
    -----END PRIVATE KEY-----
    """

    static let rsa512PKCS1 = """
    -----BEGIN RSA PRIVATE KEY-----
    MIIBOwIBAAJBALlvTPbrL526uYfNfEp9hTj2ppq3JQkXp65GZttWBHHpvS52KPSu
    kRjk4aTde2cGYzzXGz553wdWUmFqgKgMuAMCAwEAAQJARS+lw6rURUFZ37VnXlOe
    1TYRyz/x7YaJ5ZgW4FcjqWwtQM6Q1E4pjQz7FJ4w2/m/UHVRZBlQC/Lf2jMhC/A0
    oQIhAOr/ATBA/2i50oxBtaJVrqGt96tJlUAg9UsanRMjxZZNAiEAygJFwgVmD6vu
    3I17ILLBS8Yv3ZQK+rmfbb2e8358T48CIQDICgMM/IdusqAUXOstIRri7qBh4uV2
    DZhBMop7fHv6EQIhAII9NtZhfqzJ7+VYfjLVrNP6we98vBtsQ8KQB4P7X5A3AiA1
    CxmlOk60jdITvuS4Qvds9RAMop42KvO7+nDaJD6tdw==
    -----END RSA PRIVATE KEY-----
    """

    static let leafKeyPEM = """
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEIL9uMJsj2zs71Z5Po2JtEN732+emOx3qFB8268RI6gO8oAoGCCqGSM49
    AwEHoUQDQgAEfGBnLE1FPAexw9cKeULmHsc1wOVQU0UopsUNmGimlGh9ZUia0x+q
    rA6GnQQZz3foCnePpinGgOsvZ7M5E4W3rA==
    -----END EC PRIVATE KEY-----
    """

    static func secret(_ text: String) -> SecretBytes {
        var data = Data(text.utf8)
        return SecretBytes.consuming(&data)
    }

    static func pemData(_ text: String) -> Data { Data(text.utf8) }

    static func bearer(
        token: String = "master-bearer-token",
        server: String = "https://k8s.example:6443"
    ) throws -> KubernetesCredential {
        try KubernetesCredential(
            server: KubernetesHost.parse(server),
            caPEM: pemData(caPEM),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "agents",
            master: .bearer(secret(token))
        )
    }

    static func certificate() throws -> KubernetesCredential {
        try KubernetesCredential(
            server: KubernetesHost.parse("https://k8s.example:6443"),
            caPEM: pemData(caPEM),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "agents",
            master: .clientCertificate(certificatePEM: pemData(leafPEM), keyPEM: secret(leafKeyPEM))
        )
    }
}
