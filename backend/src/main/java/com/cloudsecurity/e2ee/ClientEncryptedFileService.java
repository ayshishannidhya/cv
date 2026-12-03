package com.cloudsecurity.e2ee;

import com.cloudsecurity.e2ee.EncryptedFileProtocol.ChunkView;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Deletion;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Descriptor;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Envelope;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.FileView;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Manifest;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Permissions;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.ProofStep;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.ShareView;
import com.cloudsecurity.e2ee.WitnessClient.Head;
import com.cloudsecurity.e2ee.WitnessClient.Keys;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.UserRepository;
import com.cloudsecurity.service.AuditService;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class ClientEncryptedFileService {
    private static final Logger LOG = LoggerFactory.getLogger(ClientEncryptedFileService.class);
    private static final int MAX_RECIPIENTS = 250;

    private final ClientEncryptedFileRepository files;
    private final ClientEncryptedVersionRepository versions;
    private final ClientEncryptedGrantRepository grants;
    private final UserRepository users;
    private final AuditService audit;
    private final WitnessClient witness;
    private final EncryptedFileSignatures signatures;
    private final ObjectMapper json;
    private final EntityManager entities;
    private final Path directory;
    private final TransactionTemplate transactions;

    public ClientEncryptedFileService(ClientEncryptedFileRepository files, ClientEncryptedVersionRepository versions,
                                      ClientEncryptedGrantRepository grants, UserRepository users, AuditService audit,
                                      WitnessClient witness, EncryptedFileSignatures signatures, ObjectMapper json,
                                      EntityManager entities, PlatformTransactionManager manager,
                                      @Value("${file.upload-dir:./encrypted-files}") String uploadDirectory) {
        this.files = files;
        this.versions = versions;
        this.grants = grants;
        this.users = users;
        this.audit = audit;
        this.witness = witness;
        this.signatures = signatures;
        this.json = json;
        this.entities = entities;
        this.directory = Path.of(uploadDirectory).toAbsolutePath().normalize().resolve("client-encrypted");
        this.transactions = new TransactionTemplate(manager);
    }

    User user(Long actorId) {
        return users.findById(actorId).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required"));
    }

    Keys register(User actor, Keys keys) {
        signatures.validateKeys(keys);
        return witness.putKeys(actor.getUsername(), keys);
    }

    Keys keys(String username) {
        if (username == null || username.length() < 3 || username.length() > 50
                || username.chars().anyMatch(Character::isISOControl)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid username");
        }
        return witness.getKeys(username).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.NOT_FOUND, "This account has no enrolled encryption identity"));
    }

    List<FileView> list(User actor) {
        List<FileView> result = new ArrayList<>();
        for (String uid : files.accessibleCandidates(actor.getUsername())) {
            var head = witness.getHead(uid);
            if (head.isEmpty() || head.get().deleted()) continue;
            if (!grantExists(head.get().digest(), actor.getUsername())) continue;
            result.add(view(loadCurrent(uid, actor, head.get())));
        }
        result.sort(Comparator.comparing(FileView::updatedAt).reversed());
        return result;
    }

    FileView describe(String uid, User actor) {
        return view(current(uid, actor));
    }

    FileView publish(User actor, String expectedUid, Descriptor descriptor, MultipartFile data) throws IOException {
        if (descriptor == null) throw badRequest("Encrypted upload descriptor is required");
        Manifest manifest = descriptor.manifest();
        signatures.validateManifest(manifest);
        boolean creating = expectedUid == null;
        String uid = manifest.fileUid();
        if ((!creating && !uid.equals(expectedUid)) || !actor.getUsername().equals(manifest.owner())) {
            throw forbidden();
        }
        if (creating && (manifest.version() != 1 || descriptor.revokedUsername() != null
                || descriptor.permissionChangeUsername() != null)) {
            throw badRequest("New uploads must start at version one");
        }

        PublicKey signer = signatures.publicSigningKey(keys(actor.getUsername()).signingKey());
        byte[] document = signatures.manifestBytes(manifest);
        signatures.verify(signer, document, descriptor.signature());
        String digest = signatures.digest(document, descriptor.signature());
        Map<String, Envelope> providedGrants = validateGrants(descriptor.envelopes(), manifest, digest, signer);
        if (creating && !providedGrants.keySet().equals(Set.of(actor.getUsername()))) {
            throw badRequest("A new upload must have only its owner grant");
        }

        ClientEncryptedVersion prepared = prepareBlob(descriptor, data, digest);
        try {
            if (creating) ensureFileRow(uid, actor);
            Publication publication = transactions.execute(status -> {
                PublicationPlan plan = publicationPlan(actor, descriptor, providedGrants, prepared, creating);
                if (plan.existing() != null) return new Publication(plan.existing(), null, false);
                stageVersion(uid, prepared, providedGrants);
                return null;
            });
            if (publication == null) {
                publication = transactions.execute(status -> {
                    PublicationPlan plan = publicationPlan(actor, descriptor, providedGrants, prepared, creating);
                    if (plan.existing() != null) return new Publication(plan.existing(), null, false);
                    witness.putHead(uid, plan.next());
                    return new Publication(view(loadCurrent(uid, actor, plan.next())), plan.revoked(), true);
                });
            }
            if (publication.changed()) {
                EventType event = creating ? EventType.FILE_UPLOADED
                        : descriptor.permissionChangeUsername() != null ? EventType.FILE_SHARED : EventType.ACCESS_REVOKED;
                record(event, Outcome.SUCCESS, actor, actor, publication.revoked(), manifest.originalName());
            }
            return publication.file();
        } finally {
            discardUnreferencedBlob(prepared);
        }
    }

    private PublicationPlan publicationPlan(User actor, Descriptor descriptor, Map<String, Envelope> providedGrants,
                                            ClientEncryptedVersion prepared, boolean creating) {
        Manifest manifest = descriptor.manifest();
        String uid = manifest.fileUid();
        ClientEncryptedFile file = lock(uid);
        if (!actor.getUsername().equals(file.username)) throw forbidden();
        var existing = witness.getHead(uid);
        Head next = new Head(manifest.version(), prepared.digest, manifest.previous(), false);
        if (existing.isPresent() && next.equals(existing.get())) {
            return new PublicationPlan(next, null, view(loadCurrent(uid, actor, next)));
        }

        User revoked = null;
        if (creating) {
            if (existing.isPresent()) throw conflict("File ID was already published");
        } else {
            if (existing.isEmpty() || existing.get().deleted()) throw notFound();
            Current current = loadCurrent(uid, actor, existing.get());
            checkRotation(current.manifest, current.version.digest, manifest);
            boolean changing = descriptor.permissionChangeUsername() != null;
            if (changing && descriptor.revokedUsername() != null) throw badRequest("Choose one access change");
            String affected = changing ? descriptor.permissionChangeUsername() : descriptor.revokedUsername();
            Envelope active = current.envelopes.get(affected);
            if (active == null || affected.equals(actor.getUsername())) {
                throw badRequest("Select a recipient with active access");
            }
            if (changing && active.delegatedBy() != null) {
                throw badRequest("Only direct recipients can receive additional permissions");
            }
            Set<String> required = current.envelopes.values().stream()
                    .filter(grant -> (changing || !affected.equals(grant.username()))
                            && !affected.equals(grant.delegatedBy()))
                    .map(Envelope::username).collect(Collectors.toSet());
            if (!providedGrants.keySet().equals(required)) {
                throw conflict("Access changed. Reload the current recipients before re-keying");
            }
            for (Envelope nextGrant : providedGrants.values()) {
                Envelope previousGrant = current.envelopes.get(nextGrant.username());
                if (!Objects.equals(previousGrant.delegatedBy(), nextGrant.delegatedBy())) {
                    throw conflict("Sharing delegation changed during re-keying");
                }
                boolean grantsDiffer = !actor.getUsername().equals(nextGrant.username())
                        && !previousGrant.effectivePermissions().equals(nextGrant.effectivePermissions());
                if (grantsDiffer != (changing && affected.equals(nextGrant.username()))) {
                    throw conflict("Unexpected permission update during re-keying");
                }
            }
            revoked = users.findByUsername(affected).orElse(null);
        }
        return new PublicationPlan(next, revoked, null);
    }

    // Commit the candidate first so a witnessed head survives a lost reply or process restart.
    // The publishing transaction acquires the file lock again and rechecks active grants.
    private void stageVersion(String uid, ClientEncryptedVersion prepared, Map<String, Envelope> providedGrants) {
        ClientEncryptedVersion staged = versions.findById(prepared.digest).orElse(null);
        if (staged == null) {
            versions.save(prepared);
            grants.saveAll(providedGrants.values().stream()
                    .map(envelope -> new ClientEncryptedGrant(uid, prepared.digest, envelope)).toList());
            return;
        }
        Map<String, Envelope> priorGrants = grants.findAllByVersionDigest(prepared.digest).stream()
                .collect(Collectors.toMap(grant -> grant.username, ClientEncryptedGrant::envelope));
        if (!priorGrants.equals(providedGrants)) {
            throw conflict("A different grant set was already staged for this version");
        }
    }

    private void checkRotation(Manifest previous, String previousDigest, Manifest next) {
        if (previous.version() == Integer.MAX_VALUE || next.version() != previous.version() + 1
                || !previousDigest.equals(next.previous())) {
            throw conflict("The file has a newer version");
        }
        if (previous.nonce().equals(next.nonce()) || previous.root().equals(next.root())
                || previous.plaintextSize() != next.plaintextSize()
                || !previous.contentType().equals(next.contentType())
                || !previous.originalName().equals(next.originalName())) {
            throw badRequest("Re-keying requires new ciphertext for the same file");
        }
    }

    private Map<String, Envelope> validateGrants(List<Envelope> candidate, Manifest manifest, String digest,
                                                  PublicKey signer) {
        if (candidate == null || candidate.isEmpty() || candidate.size() > MAX_RECIPIENTS + 1) {
            throw badRequest("Invalid number of recipient grants");
        }
        Map<String, Envelope> result = new LinkedHashMap<>();
        for (Envelope envelope : candidate) {
            verifyGrant(manifest, digest, signer, envelope);
            if (!envelope.legacy() && !manifest.owner().equals(envelope.issuer())) {
                throw badRequest("The owner must sign grants for a new file version");
            }
            if (result.putIfAbsent(envelope.username(), envelope) != null) {
                throw badRequest("Duplicate recipient grant");
            }
        }
        verifyGrantRelationships(manifest.owner(), result);
        return result;
    }

    private void verifyGrant(Manifest manifest, String digest, PublicKey signer, Envelope envelope) {
        signatures.validateEnvelope(envelope);
        signatures.verify(signer, signatures.grantBytes(manifest, digest, envelope), envelope.signature());
    }

    private void verifyGrantRelationships(String owner, Map<String, Envelope> all) {
        if (!all.containsKey(owner)) throw EncryptedMerkleIndex.corrupt();
        for (Envelope grant : all.values()) {
            String delegator = grant.delegatedBy();
            if (delegator == null) {
                if (!grant.legacy() && !owner.equals(grant.issuer())) throw forbidden();
                continue;
            }
            if (owner.equals(grant.username()) || owner.equals(delegator)) throw forbidden();
            Envelope parent = all.get(delegator);
            if (parent == null || parent.delegatedBy() != null) throw forbidden();
            Permissions parentPermissions = parent.effectivePermissions();
            Permissions child = grant.effectivePermissions();
            if ((!owner.equals(grant.issuer()) && !delegator.equals(grant.issuer()))
                    || !parentPermissions.reshare() || child.reshare() || child.deleteForEveryone()
                    || (child.download() && !parentPermissions.download())) {
                throw forbidden();
            }
        }
    }

    private ClientEncryptedVersion prepareBlob(Descriptor descriptor, MultipartFile data, String digest)
            throws IOException {
        Manifest manifest = descriptor.manifest();
        if (data.getSize() != manifest.encryptedSize()) throw EncryptedMerkleIndex.corrupt();
        Files.createDirectories(directory);
        String blob = UUID.randomUUID().toString();
        Path path = directory.resolve(blob);
        boolean complete = false;
        try (InputStream source = data.getInputStream();
             FileChannel target = FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            String index = EncryptedMerkleIndex.index(source, Channels.newOutputStream(target), manifest);
            target.force(true);
            ClientEncryptedVersion prepared = new ClientEncryptedVersion(digest, manifest.fileUid(),
                    manifest.version(), json.writeValueAsString(manifest), descriptor.signature(), blob, index);
            complete = true;
            return prepared;
        } finally {
            if (!complete) Files.deleteIfExists(path);
        }
    }

    private void discardUnreferencedBlob(ClientEncryptedVersion prepared) {
        try {
            var stored = versions.findById(prepared.digest);
            if (stored.isEmpty() || !prepared.blob.equals(stored.get().blob)) {
                Files.deleteIfExists(directory.resolve(prepared.blob));
            }
        } catch (IOException | RuntimeException failure) {
            LOG.warn("Could not clean an unused encrypted staging file", failure);
        }
    }

    private void ensureFileRow(String uid, User actor) {
        if (files.existsById(uid)) return;
        try {
            transactions.executeWithoutResult(status -> {
                entities.persist(new ClientEncryptedFile(uid, actor.getUsername()));
                files.flush();
            });
        } catch (DataIntegrityViolationException failure) {
            if (!files.existsById(uid)) throw failure;
        }
    }

    void share(String uid, User actor, Envelope envelope) {
        ShareActivity shared = transactions.execute(status -> {
            lock(uid);
            Current current = current(uid, actor);
            if (!current.permissions().reshare()) throw forbidden();
            signatures.validateEnvelope(envelope);
            boolean ownerGrant = current.owner.getId().equals(actor.getId());
            String actorName = actor.getUsername();
            if (ownerGrant) {
                if (envelope.delegatedBy() != null || (!envelope.legacy() && !actorName.equals(envelope.issuer()))) {
                    throw forbidden();
                }
            } else if (!actorName.equals(envelope.issuer()) || !actorName.equals(envelope.delegatedBy())) {
                throw forbidden();
            }
            PublicKey signer = ownerGrant ? current.signer : signingKey(actorName);
            signatures.verify(signer, signatures.grantBytes(current.manifest, current.version.digest, envelope),
                    envelope.signature());
            if (actorName.equals(envelope.username())) throw badRequest("You already have access to this file");
            Map<String, Envelope> candidate = new LinkedHashMap<>(current.envelopes);
            candidate.put(envelope.username(), envelope);
            verifyGrantRelationships(current.manifest.owner(), candidate);
            User user = users.findByUsername(envelope.username()).orElseThrow(() ->
                    new ResponseStatusException(HttpStatus.NOT_FOUND, "Recipient account was not found"));
            keys(envelope.username());
            Envelope existing = current.envelopes.get(envelope.username());
            if (existing != null) {
                if (existing.equals(envelope)) return null;
                throw conflict("The recipient already has access");
            }
            if (current.envelopes.size() >= MAX_RECIPIENTS + 1) throw badRequest("Recipient limit reached");
            grants.save(new ClientEncryptedGrant(uid, current.version.digest, envelope));
            return new ShareActivity(current.owner, user, current.manifest.originalName());
        });
        if (shared != null) {
            record(EventType.FILE_SHARED, Outcome.SUCCESS, actor, shared.owner(), shared.recipient(), shared.fileName());
        }
    }

    List<String> recipients(String uid, User actor) {
        Current current = current(uid, actor);
        if (!current.owner.getId().equals(actor.getId())) throw forbidden();
        return current.envelopes.keySet().stream().filter(username -> !username.equals(actor.getUsername()))
                .sorted().toList();
    }

    List<ShareView> shareDetails(String uid, User actor) {
        Current current = current(uid, actor);
        boolean isOwner = current.owner.getId().equals(actor.getId());
        if (!isOwner && !current.permissions().reshare()) throw forbidden();
        return current.envelopes.values().stream()
                .filter(grant -> !grant.username().equals(actor.getUsername()))
                .filter(grant -> isOwner || actor.getUsername().equals(grant.delegatedBy()))
                .sorted(Comparator.comparing(Envelope::username))
                .map(grant -> new ShareView(grant.username(), grant.effectivePermissions(), grant.delegatedBy()))
                .toList();
    }

    void delete(String uid, User actor, Deletion deletion) {
        Current removed = transactions.execute(status -> {
            lock(uid);
            if (deletion == null || deletion.version() <= 0 || deletion.version() == Integer.MAX_VALUE
                    || !EncryptedFileSignatures.isDigest(deletion.digest())) {
                throw badRequest("Invalid deletion descriptor");
            }
            Head head = witness.getHead(uid).orElseThrow(ClientEncryptedFileService::notFound);
            Current current = head.deleted() ? null : loadCurrent(uid, actor, head);
            if (current != null && !current.permissions().deleteForEveryone()) throw forbidden();
            if (current != null && (head.version() != deletion.version() || !head.digest().equals(deletion.digest()))) {
                throw conflict("The file has a newer version");
            }
            PublicKey signer = signingKey(actor.getUsername());
            byte[] document = signatures.deletionBytes(uid, deletion);
            signatures.verify(signer, document, deletion.signature());
            Head tombstone = new Head(deletion.version() + 1, signatures.digest(document, deletion.signature()),
                    deletion.digest(), true);
            if (head.equals(tombstone)) return null;
            if (current == null) throw notFound();
            witness.putHead(uid, tombstone);
            return current;
        });
        if (removed != null) {
            User recipient = removed.owner.getId().equals(actor.getId()) ? null : actor;
            record(EventType.FILE_DELETED, Outcome.SUCCESS, actor, removed.owner, recipient,
                    removed.manifest.originalName());
        }
    }

    ChunkView chunk(String uid, User actor, int index, Integer expectedVersion) throws IOException {
        Current current = current(uid, actor);
        requireDownload(current);
        Manifest manifest = current.manifest;
        checkExpectedVersion(manifest, expectedVersion);
        if (index < 0 || index >= manifest.chunkCount()) throw notFound();
        Path path = blobPath(current.version);
        ByteBuffer chunk = ByteBuffer.allocate(manifest.chunkLength(index));
        try (FileChannel source = FileChannel.open(path, StandardOpenOption.READ)) {
            if (source.size() != manifest.encryptedSize()) throw EncryptedMerkleIndex.corrupt();
            source.position((long) index * (manifest.chunkSize() + EncryptedFileProtocol.TAG_SIZE));
            while (chunk.hasRemaining()) {
                if (source.read(chunk) == -1) throw EncryptedMerkleIndex.corrupt();
            }
        } catch (NoSuchFileException failure) {
            throw EncryptedMerkleIndex.corrupt();
        }
        List<ProofStep> proof = EncryptedMerkleIndex.proof(current.version.merkleIndex, index, manifest.chunkCount());
        EncryptedMerkleIndex.verify(chunk.array(), proof, manifest.root());
        confirmCurrent(current);
        return new ChunkView(index, EncryptedFileSignatures.base64(chunk.array()), proof);
    }

    Download download(String uid, User actor, Integer expectedVersion) throws IOException {
        Current current = current(uid, actor);
        requireDownload(current);
        checkExpectedVersion(current.manifest, expectedVersion);
        try {
            return snapshot(current);
        } catch (EncryptedMerkleIndex.IntegrityFailure failure) {
            throw new DownloadIntegrityException(current.owner, current.manifest.originalName(), failure);
        }
    }

    private void requireDownload(Current current) {
        if (!current.permissions().download()) throw forbidden();
    }

    private Download snapshot(Current current) throws IOException {
        Path temporary = Files.createTempFile("cloudvault-e2ee-", ".tmp");
        FileChannel snapshot = null;
        boolean accepted = false;
        try {
            snapshot = FileChannel.open(temporary, StandardOpenOption.READ, StandardOpenOption.WRITE,
                    StandardOpenOption.DELETE_ON_CLOSE);
            try (FileChannel source = FileChannel.open(blobPath(current.version), StandardOpenOption.READ)) {
                if (source.size() != current.manifest.encryptedSize()) throw EncryptedMerkleIndex.corrupt();
                EncryptedMerkleIndex.index(Channels.newInputStream(source), Channels.newOutputStream(snapshot),
                        current.manifest);
            } catch (NoSuchFileException failure) {
                throw EncryptedMerkleIndex.corrupt();
            }
            snapshot.position(0);
            confirmCurrent(current);
            accepted = true;
            return new Download(Channels.newInputStream(snapshot), current.manifest.encryptedSize(), current.owner,
                    current.manifest.originalName());
        } finally {
            if (!accepted) {
                if (snapshot == null) {
                    Files.deleteIfExists(temporary);
                } else {
                    snapshot.close();
                }
            }
        }
    }

    private void checkExpectedVersion(Manifest manifest, Integer expectedVersion) {
        if (expectedVersion != null && manifest.version() != expectedVersion) {
            throw conflict("The file has a newer version");
        }
    }

    private void confirmCurrent(Current current) {
        Head head = witness.getHead(current.manifest.fileUid()).orElseThrow(ClientEncryptedFileService::notFound);
        if (head.deleted() || !current.version.digest.equals(head.digest())) {
            throw conflict("The file has a newer version");
        }
    }

    private Path blobPath(ClientEncryptedVersion version) {
        try {
            signatures.validateUid(version.blob);
            Path path = directory.resolve(version.blob);
            if (Files.isRegularFile(path)) return path;
        } catch (ResponseStatusException failure) {
            throw EncryptedMerkleIndex.corrupt();
        }
        throw EncryptedMerkleIndex.corrupt();
    }

    private ClientEncryptedFile lock(String uid) {
        signatures.validateUid(uid);
        return files.lockFile(uid).orElseThrow(ClientEncryptedFileService::notFound);
    }

    private Current current(String uid, User actor) {
        signatures.validateUid(uid);
        Head head = witness.getHead(uid).orElseThrow(ClientEncryptedFileService::notFound);
        if (head.deleted()) throw notFound();
        return loadCurrent(uid, actor, head);
    }

    private Current loadCurrent(String uid, User actor, Head head) {
        if (!grantExists(head.digest(), actor.getUsername())) throw forbidden();
        ClientEncryptedFile file = files.findById(uid).orElseThrow(EncryptedMerkleIndex::corrupt);
        ClientEncryptedVersion version = versions.findById(head.digest()).orElseThrow(EncryptedMerkleIndex::corrupt);
        if (!version.fileUid.equals(uid) || version.sequence != head.version()) throw EncryptedMerkleIndex.corrupt();

        Manifest manifest;
        try {
            manifest = json.readValue(version.manifest, Manifest.class);
            signatures.validateManifest(manifest);
        } catch (JsonProcessingException | ResponseStatusException failure) {
            throw EncryptedMerkleIndex.corrupt();
        }
        if (!uid.equals(manifest.fileUid()) || head.version() != manifest.version()
                || !head.previous().equals(manifest.previous()) || !file.username.equals(manifest.owner())) {
            throw EncryptedMerkleIndex.corrupt();
        }

        PublicKey signer = signingKey(manifest.owner());
        byte[] document = signatures.manifestBytes(manifest);
        signatures.verify(signer, document, version.signature);
        if (!head.digest().equals(signatures.digest(document, version.signature))) throw EncryptedMerkleIndex.corrupt();

        Map<String, Envelope> validGrants = new LinkedHashMap<>();
        Map<String, PublicKey> signers = new LinkedHashMap<>();
        signers.put(manifest.owner(), signer);
        for (ClientEncryptedGrant grant : grants.findAllByVersionDigest(head.digest())) {
            Envelope envelope = grant.envelope();
            if (!uid.equals(grant.fileUid)) throw EncryptedMerkleIndex.corrupt();
            signatures.validateEnvelope(envelope);
            String issuer = envelope.legacy() ? manifest.owner() : envelope.issuer();
            if (!manifest.owner().equals(issuer) && !issuer.equals(envelope.delegatedBy())) throw forbidden();
            PublicKey issuerKey = signers.computeIfAbsent(issuer, this::signingKey);
            signatures.verify(issuerKey, signatures.grantBytes(manifest, head.digest(), envelope), envelope.signature());
            if (validGrants.putIfAbsent(envelope.username(), envelope) != null) throw EncryptedMerkleIndex.corrupt();
        }
        verifyGrantRelationships(manifest.owner(), validGrants);
        if (!validGrants.containsKey(actor.getUsername())) throw forbidden();
        User owner = users.findByUsername(file.username).orElseThrow(EncryptedMerkleIndex::corrupt);
        return new Current(file, version, manifest, validGrants, signer, owner, actor);
    }

    private PublicKey signingKey(String username) {
        return signatures.publicSigningKey(keys(username).signingKey());
    }

    private boolean grantExists(String digest, String username) {
        return grants.existsById(ClientEncryptedGrant.key(digest, username));
    }

    private FileView view(Current current) {
        Permissions permissions = current.permissions();
        Envelope envelope = permissions.download() || permissions.reshare()
                ? current.envelopes.get(current.actor.getUsername()) : null;
        Envelope parent = envelope != null && envelope.delegatedBy() != null
                ? current.envelopes.get(envelope.delegatedBy()) : null;
        return new FileView(current.manifest, current.version.signature, current.version.digest,
                envelope, current.file.createdAt,
                current.version.createdAt, !current.owner.getId().equals(current.actor.getId()),
                current.envelopes.size() - 1, permissions, parent);
    }

    void record(EventType type, Outcome outcome, User actor, User owner, User recipient, String name) {
        try {
            audit.record(type, outcome, actor.getId(), owner == null ? null : owner.getId(),
                    recipient == null ? null : recipient.getId(), null, name);
        } catch (RuntimeException failure) {
            LOG.warn("Could not record encrypted file activity {}", type, failure);
        }
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static ResponseStatusException conflict(String message) {
        return new ResponseStatusException(HttpStatus.CONFLICT, message);
    }

    private static ResponseStatusException forbidden() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "File not found");
    }

    private record Publication(FileView file, User revoked, boolean changed) {}

    private record PublicationPlan(Head next, User revoked, FileView existing) {}

    private record ShareActivity(User owner, User recipient, String fileName) {}

    private record Current(ClientEncryptedFile file, ClientEncryptedVersion version, Manifest manifest,
                           Map<String, Envelope> envelopes, PublicKey signer, User owner, User actor) {
        Permissions permissions() {
            return owner.getId().equals(actor.getId())
                    ? Permissions.OWNER : envelopes.get(actor.getUsername()).effectivePermissions();
        }
    }

    static final class DownloadIntegrityException extends ResponseStatusException {
        final User owner;
        final String fileName;

        DownloadIntegrityException(User owner, String fileName, ResponseStatusException cause) {
            super(cause.getStatusCode(), cause.getReason(), cause);
            this.owner = owner;
            this.fileName = fileName;
        }
    }

    record Download(InputStream stream, long size, User owner, String fileName) implements AutoCloseable {
        @Override
        public void close() throws IOException { stream.close(); }
    }
}
