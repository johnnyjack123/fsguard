namespace Fsguard;

// The handle-relative primitives (NtCreateFile, openat) have no asynchronous form, so the Async
// variants run the synchronous operation on the thread pool. They keep UI threads responsive; they
// do not save threads. Cancellation is honoured before the operation starts, never halfway through,
// so an atomic write is either done or not started.
public sealed partial class Guard
{
    private static Task<T> Run<T>(Func<T> action, CancellationToken cancellationToken) =>
        Task.Run(action, cancellationToken);

    private static Task Run(Action action, CancellationToken cancellationToken) =>
        Task.Run(action, cancellationToken);

    /// <summary>Asynchronous <see cref="Read"/>.</summary>
    public Task<byte[]> ReadAsync(string path, CancellationToken cancellationToken = default) =>
        Run(() => Read(path), cancellationToken);

    /// <summary>Asynchronous <see cref="ReadText"/>.</summary>
    public Task<string> ReadTextAsync(string path, CancellationToken cancellationToken = default) =>
        Run(() => ReadText(path), cancellationToken);

    /// <summary>Asynchronous <see cref="ListDir"/>.</summary>
    public Task<IReadOnlyList<DirEntry>> ListDirAsync(string path, CancellationToken cancellationToken = default) =>
        Run(() => ListDir(path), cancellationToken);

    /// <summary>Asynchronous <see cref="Metadata"/>.</summary>
    public Task<FileMetadata> MetadataAsync(string path, CancellationToken cancellationToken = default) =>
        Run(() => Metadata(path), cancellationToken);

    /// <summary>Asynchronous <see cref="Write(string, ReadOnlySpan{byte}, WriteOptions?)"/>.</summary>
    public Task WriteAsync(string path, ReadOnlyMemory<byte> data, WriteOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => Write(path, data.Span, options), cancellationToken);

    /// <summary>Asynchronous <see cref="WriteText"/>.</summary>
    public Task WriteTextAsync(string path, string text, WriteOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => WriteText(path, text, options), cancellationToken);

    /// <summary>Asynchronous <see cref="Append(string, ReadOnlySpan{byte}, AppendOptions?)"/>.</summary>
    public Task AppendAsync(string path, ReadOnlyMemory<byte> data, AppendOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => Append(path, data.Span, options), cancellationToken);

    /// <summary>Asynchronous <see cref="AppendText"/>.</summary>
    public Task AppendTextAsync(string path, string text, AppendOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => AppendText(path, text, options), cancellationToken);

    /// <summary>Asynchronous <see cref="CreateDir"/>.</summary>
    public Task CreateDirAsync(string path, CreateDirOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => CreateDir(path, options), cancellationToken);

    /// <summary>Asynchronous <see cref="Copy"/>.</summary>
    public Task CopyAsync(string source, string destination, MoveOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => Copy(source, destination, options), cancellationToken);

    /// <summary>Asynchronous <see cref="Rename"/>.</summary>
    public Task RenameAsync(string source, string destination, MoveOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => Rename(source, destination, options), cancellationToken);

    /// <summary>Asynchronous <see cref="DeleteFile"/>.</summary>
    public Task DeleteFileAsync(string path, DeleteOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => DeleteFile(path, options), cancellationToken);

    /// <summary>Asynchronous <see cref="DeleteDir"/>.</summary>
    public Task DeleteDirAsync(string path, DeleteOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => DeleteDir(path, options), cancellationToken);

    /// <summary>Asynchronous <see cref="DeleteTree"/>.</summary>
    public Task<DeleteStats> DeleteTreeAsync(string path, DeleteTreeOptions? options = null, CancellationToken cancellationToken = default) =>
        Run(() => DeleteTree(path, options), cancellationToken);

    /// <summary>Asynchronous <see cref="Open(string, OpenMode)"/>; the stream itself supports async I/O calls.</summary>
    public Task<FileStream> OpenAsync(string path, OpenMode mode = OpenMode.Read, CancellationToken cancellationToken = default) =>
        Run(() => Open(path, mode), cancellationToken);
}
