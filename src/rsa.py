"""
RSA Encryption Implementation

Author: Mainuddin Monsur Robin, MD Anisur Rahman
Date: December 12, 2023
Description: This program implements the RSA encryption, decryption with CRT.
"""
from abc import ABC, abstractmethod


class RSA(ABC):
    @abstractmethod
    def compute_n(self) -> int:
        pass

    @abstractmethod
    def compute_phi(self) -> int:
        pass

    @abstractmethod
    def choose_e(self, phi: int) -> int:
        pass

    @abstractmethod
    def compute_d(self, e: int, phi: int) -> int:
        pass

    #@abstractmethod
    def constant_time_pow(self, base: int, exponent: int, modulus: int) -> int:
        pass

    @abstractmethod
    def encrypt(self, message: int, e: int) -> int:
        pass

    @abstractmethod
    def decrypt(self, encrypted_msg: int, d: int) -> int:
        pass

    @abstractmethod
    def signing(self, message: int, d: int) -> int:
        pass

    @abstractmethod
    def verifying(self, signature: int, e: int) -> int:
        pass
