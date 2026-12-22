def forge(oracle) -> bytes:
    info = oracle.info()
    A = info["public_key"]
    print("message:     ", info["message"])
    print("public key A:", A.hex())
    print("small order? ", A in info["small_order_points"])

    # A signature is 64 bytes: R (a point, 32 bytes) followed by S (a number, 32 bytes).
    # This writes the number 7 as 32 bytes, lowest byte first. S must not be 0.
    S = (7).to_bytes(32, "little")

    # TODO: ZIP215 mode checks that  8 * (R + k*A - S*B)  is the zero point.
    # A has small order. Which part of this check is already the zero point?
    # Find an R that makes the rest the zero point too, for an S that you choose.
    # For now R is only a copy of the public key, so the check fails.
    R = A

    return R + S
