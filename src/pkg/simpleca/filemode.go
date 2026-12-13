// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package simpleca

import (
	"os"
	"time"

	"github.com/skoszewski/simple-storage/files"
	"github.com/skoszewski/simple-storage/files/localfs"
)

/*
FileOptions are the options of the stores of the files simple-ca keeps: a wait of 10 seconds for
the lock of a file, exact modes, and the owner and group of a replaced file kept and those of the
directory given to a new file or directory.
*/
var FileOptions = files.Options{LockTimeout: 10 * time.Second, ExactPerm: true, KeepOwner: true}

// FS is the local file system of the files simple-ca keeps, named by paths, with FileOptions.
var FS = localfs.NewOS(FileOptions)

// PrivateGroupWriteEnv is the environment variable that, when it is set, gives the group of a
// CA directory the reading and writing of its private files and directories.
const PrivateGroupWriteEnv = "SIMPLE_CA_PRIVATE_GROUP_WRITE"

// PrivateMode returns the mode of a private file: 0660 when SIMPLE_CA_PRIVATE_GROUP_WRITE is
// set, else 0600.
func PrivateMode() os.FileMode {
	if os.Getenv(PrivateGroupWriteEnv) != "" {
		return 0o660
	}
	return 0o600
}

// DirMode returns the mode of a directory made in a CA directory: 0770 when
// SIMPLE_CA_PRIVATE_GROUP_WRITE is set, else 0750.
func DirMode() os.FileMode {
	if os.Getenv(PrivateGroupWriteEnv) != "" {
		return 0o770
	}
	return 0o750
}
