package com.cloudsecurity.e2ee;

import com.cloudsecurity.e2ee.ClientEncryptedFileService.DownloadIntegrityException;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.ChunkView;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Deletion;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Descriptor;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Envelope;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.FileView;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.ShareView;
import com.cloudsecurity.e2ee.WitnessClient.Keys;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.User;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/api/e2ee")
public class ClientEncryptedFileController {
    private static final Logger LOG = LoggerFactory.getLogger(ClientEncryptedFileController.class);
    private static final int MAX_DESCRIPTOR_LENGTH = 384 * 1024;
    private final ClientEncryptedFileService files;
    private final ObjectMapper json;

    public ClientEncryptedFileController(ClientEncryptedFileService files, ObjectMapper json) {
        this.files = files;
        this.json = json;
    }

    @PostMapping("/keys/me")
    public ResponseEntity<Keys> register(@RequestBody Keys keys, Authentication authentication) {
        return noStore(files.register(actor(authentication), keys));
    }

    @GetMapping("/keys")
    public ResponseEntity<Keys> keys(@RequestParam String username) {
        return noStore(files.keys(username));
    }

    @GetMapping("/keys/{username}")
    public ResponseEntity<Keys> keysByPath(@PathVariable String username) {
        return keys(username);
    }

    @GetMapping("/files")
    public ResponseEntity<List<FileView>> list(Authentication authentication) {
        return noStore(files.list(actor(authentication)));
    }

    @PostMapping(value = "/files", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<FileView> upload(@RequestParam("ciphertext") MultipartFile data,
                                          @RequestParam("descriptor") String descriptor,
                                          Authentication authentication) throws IOException {
        User actor = actor(authentication);
        try {
            return noStore(files.publish(actor, null, descriptor(descriptor), data));
        } catch (ResponseStatusException failure) {
            recordFailure(EventType.FILE_UPLOADED, actor, null, null, failure);
            throw failure;
        }
    }

    @GetMapping("/files/{uid}")
    public ResponseEntity<FileView> get(@PathVariable String uid, Authentication authentication) {
        return noStore(files.describe(uid, actor(authentication)));
    }

    @GetMapping("/files/{uid}/content")
    public void download(@PathVariable String uid, @RequestParam(required = false) Integer version,
                         Authentication authentication, HttpServletResponse response) throws IOException {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        User actor = actor(authentication);
        User owner = null;
        String name = null;
        try (var download = files.download(uid, actor, version)) {
            owner = download.owner();
            name = download.fileName();
            User recipient = owner.getId().equals(actor.getId()) ? null : actor;
            files.record(EventType.FILE_DOWNLOADED, Outcome.AUTHORIZED, actor, owner, recipient, name);
            response.setHeader("X-Content-Type-Options", "nosniff");
            response.setContentType(MediaType.APPLICATION_OCTET_STREAM_VALUE);
            response.setContentLengthLong(download.size());
            download.stream().transferTo(response.getOutputStream());
            response.flushBuffer();
            files.record(EventType.FILE_DOWNLOADED, Outcome.SUCCESS, actor, owner, recipient, name);
        } catch (DownloadIntegrityException failure) {
            recordFailure(EventType.FILE_DOWNLOADED, actor, failure.owner, failure.fileName, failure);
            throw failure;
        } catch (ResponseStatusException failure) {
            recordFailure(EventType.FILE_DOWNLOADED, actor, owner, name, failure);
            throw failure;
        } catch (IOException failure) {
            files.record(EventType.FILE_DOWNLOADED, Outcome.FAILED, actor, owner, null, name);
            if (!response.isCommitted()) {
                response.reset();
                response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                throw failure;
            }
            LOG.debug("Encrypted file transfer ended early for {}", uid, failure);
        }
    }

    @GetMapping("/files/{uid}/chunks/{index}")
    public ResponseEntity<ChunkView> chunk(@PathVariable String uid, @PathVariable int index,
                                           @RequestParam(required = false) Integer version,
                                           Authentication authentication) throws IOException {
        User actor = actor(authentication);
        try {
            return noStore(files.chunk(uid, actor, index, version));
        } catch (ResponseStatusException failure) {
            recordFailure(EventType.FILE_DOWNLOADED, actor, null, null, failure);
            throw failure;
        }
    }

    @GetMapping("/files/{uid}/shares")
    public ResponseEntity<List<String>> shares(@PathVariable String uid, Authentication authentication) {
        return noStore(files.recipients(uid, actor(authentication)));
    }

    @GetMapping("/files/{uid}/share-details")
    public ResponseEntity<List<ShareView>> shareDetails(@PathVariable String uid, Authentication authentication) {
        return noStore(files.shareDetails(uid, actor(authentication)));
    }

    @PostMapping("/files/{uid}/shares")
    public ResponseEntity<Void> share(@PathVariable String uid, @RequestBody Envelope envelope,
                                      Authentication authentication) {
        User actor = actor(authentication);
        try {
            files.share(uid, actor, envelope);
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
        } catch (ResponseStatusException failure) {
            recordFailure(EventType.FILE_SHARED, actor, null, null, failure);
            throw failure;
        }
    }

    @PostMapping(value = "/files/{uid}/rotate", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<FileView> rotate(@PathVariable String uid, @RequestParam("ciphertext") MultipartFile data,
                                           @RequestParam("descriptor") String descriptor,
                                           Authentication authentication) throws IOException {
        User actor = actor(authentication);
        Descriptor request = descriptor(descriptor);
        try {
            return noStore(files.publish(actor, uid, request, data));
        } catch (ResponseStatusException failure) {
            EventType event = request.permissionChangeUsername() != null ? EventType.FILE_SHARED : EventType.ACCESS_REVOKED;
            recordFailure(event, actor, null, null, failure);
            throw failure;
        }
    }

    @DeleteMapping("/files/{uid}")
    public ResponseEntity<Void> delete(@PathVariable String uid, @RequestBody Deletion deletion,
                                       Authentication authentication) {
        User actor = actor(authentication);
        try {
            files.delete(uid, actor, deletion);
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
        } catch (ResponseStatusException failure) {
            recordFailure(EventType.FILE_DELETED, actor, null, null, failure);
            throw failure;
        }
    }

    private User actor(Authentication authentication) {
        return files.user((Long) authentication.getPrincipal());
    }

    private Descriptor descriptor(String raw) {
        if (raw.length() > MAX_DESCRIPTOR_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Encrypted upload descriptor is too large");
        }
        try {
            return json.readValue(raw, Descriptor.class);
        } catch (JsonProcessingException failure) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid encrypted upload descriptor", failure);
        }
    }

    private <T> ResponseEntity<T> noStore(T data) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(data);
    }

    private void recordFailure(EventType type, User actor, User owner, String filename,
                               ResponseStatusException failure) {
        HttpStatus status = HttpStatus.resolve(failure.getStatusCode().value());
        Outcome outcome = switch (status) {
            case FORBIDDEN, UNAUTHORIZED -> Outcome.DENIED;
            case CONFLICT -> Outcome.INTEGRITY_FAILED;
            default -> Outcome.FAILED;
        };
        User recipient = owner == null || owner.getId().equals(actor.getId()) ? null : actor;
        files.record(type, outcome, actor, owner, recipient, filename);
    }
}
