// Resets the rights of everything in the folder of CustomActionData to the inherited ones. A link is
// reset itself and not entered: icacls /t follows junctions, so each folder is reset on its own.
function resetCaDirFiles() {
    var files = new ActiveXObject("Scripting.FileSystemObject");
    var shell = new ActiveXObject("WScript.Shell");
    var icacls = shell.ExpandEnvironmentStrings("%SystemRoot%\\System32\\icacls.exe");
    var folders = [Session.Property("CustomActionData")];
    while (folders.length > 0) {
        var folder = files.GetFolder(folders.pop());
        if (folder.Files.Count === 0 && folder.SubFolders.Count === 0) {
            continue;
        }
        var all = files.BuildPath(folder.Path, "*");
        if (shell.Run('"' + icacls + '" "' + all + '" /reset /l /q', 0, true) !== 0) {
            // msiDoActionStatusFailure
            return 3;
        }
        for (var e = new Enumerator(folder.SubFolders); !e.atEnd(); e.moveNext()) {
            // 1024 is the attribute of a link.
            if ((e.item().Attributes & 1024) === 0) {
                folders.push(e.item().Path);
            }
        }
    }
    return 1;
}

// Sets CADIRNOTEMPTY to 1 when the folder of CADIR holds a file or a folder, or cannot be listed,
// and writes it to the log of the installation; else it empties the property.
function checkCaDir() {
    var folder = Session.Property("CADIR");
    var files = new ActiveXObject("Scripting.FileSystemObject");
    var notEmpty = "";
    if (files.FolderExists(folder)) {
        try {
            var found = files.GetFolder(folder);
            if (found.Files.Count > 0 || found.SubFolders.Count > 0) {
                notEmpty = "1";
            }
        } catch (e) {
            notEmpty = "1";
        }
    }
    Session.Property("CADIRNOTEMPTY") = notEmpty;
    if (notEmpty) {
        var record = Session.Installer.CreateRecord(1);
        record.StringData(0) = "The CA data folder [1] already contains files.";
        record.StringData(1) = folder;
        // msiMessageTypeInfo
        Session.Message(0x04000000, record);
    }
    return 1;
}
