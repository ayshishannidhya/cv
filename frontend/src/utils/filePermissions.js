export const defaultRecipientPermissions = Object.freeze({
  download: true,
  reshare: false,
  deleteForEveryone: false,
});

export function canDownload(file) {
  return !file.clientEncrypted || file.owner || file.permissions?.download !== false;
}

export function canShare(file) {
  return file.owner || (file.clientEncrypted && file.permissions?.reshare === true);
}

export function canDeleteForEveryone(file) {
  return file.owner || (file.clientEncrypted && file.permissions?.deleteForEveryone === true);
}
