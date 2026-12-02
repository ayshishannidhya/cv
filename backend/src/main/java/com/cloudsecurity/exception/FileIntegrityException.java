package com.cloudsecurity.exception;

public class FileIntegrityException extends RuntimeException {

    public FileIntegrityException() {
        super("File integrity verification failed");
    }

    public FileIntegrityException(Throwable cause) {
        super("File integrity verification failed", cause);
    }
}
