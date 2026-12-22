namespace PqcReady.Core.Tests;

public class UserCatalogTests
{
    private static UserCatalog Parse(string entries) =>
        UserCatalog.Parse($"<pqcReadyCatalog version=\"1\">\n{entries}\n</pqcReadyCatalog>");

    private static UserApi Single(string entry)
    {
        var catalog = Parse(entry);
        Assert.Empty(catalog.Errors);
        return Assert.Single(catalog.Entries).Api;
    }

    [Theory]
    [InlineData("pqc-ready.catalog.xml", true)]
    [InlineData("/src/PQC-Ready.Catalog.xml", true)]
    [InlineData("C:\\src\\acme.pqc-ready.catalog.xml", true)]
    [InlineData("C:\\src\\pqc-ready.catalog.xml", true)]
    [InlineData("mypqc-ready.catalog.xml", false)]
    [InlineData("catalog.xml", false)]
    public void A_catalog_file_is_known_by_its_name(string path, bool expected) =>
        Assert.Equal(expected, UserCatalog.IsCatalogFile(path));

    [Fact]
    public void A_method_with_a_size_parameter_and_a_default() =>
        Assert.Equal(
            new UserApi("Acme.Keys", UserApiMember.Method, "NewRsa", "RSA", KeyBits: "bits", DefaultKeyBits: 2048),
            Single("<api type=\"Acme.Keys\" method=\"NewRsa\" algorithm=\"RSA\" keyBits=\"bits\" defaultKeyBits=\"2048\" />"));

    [Fact]
    public void A_constructor() =>
        Assert.Equal(
            new UserApi("Acme.Cipher", UserApiMember.Constructor, null, "3DES"),
            Single("<api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"3DES\" />"));

    [Fact]
    public void A_property_and_the_catalog_spelling_of_the_algorithm() =>
        Assert.Equal(
            new UserApi("Acme.Box", UserApiMember.Property, "Default", "AES", DefaultKeyBits: 128),
            Single("<api type=\"Acme.Box\" property=\"Default\" algorithm=\"aes\" defaultKeyBits=\"128\" />"));

    [Fact]
    public void Aes_key_bytes() =>
        Assert.Equal("key", Single("<api type=\"Acme.Box\" method=\"Seal\" algorithm=\"AES\" keyBytes=\"key\" />").KeyBytes);

    [Theory]
    [InlineData("SHA-1", "", 160)]
    [InlineData("MD5", "", 128)]
    [InlineData("SHA-2", "hashBits=\"256\"", 256)]
    [InlineData("SHA-3", "hashBits=\"512\"", 512)]
    public void A_hash_has_its_output_size(string algorithm, string attribute, int bits) =>
        Assert.Equal(bits, Single($"<api type=\"Acme.H\" method=\"Hash\" algorithm=\"{algorithm}\" {attribute} />").HashBits);

    [Theory]
    [InlineData("<api method=\"M\" algorithm=\"RSA\" />", "type")]
    [InlineData("<api type=\" \" method=\"M\" algorithm=\"RSA\" />", "type")]
    [InlineData("<api type=\"T\" algorithm=\"RSA\" />", "exactly one of method, property or constructor")]
    [InlineData("<api type=\"T\" method=\"M\" property=\"P\" algorithm=\"RSA\" />", "exactly one of method, property or constructor")]
    [InlineData("<api type=\"T\" constructor=\"yes\" algorithm=\"RSA\" />", "constructor must be \"true\"")]
    [InlineData("<api type=\"T\" method=\"M\" />", "algorithm")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA2\" />", "unknown algorithm \"RSA2\"")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"TLS\" />", "TLS")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA\" keybits=\"b\" />", "unknown attribute \"keybits\"")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA\" defaultKeyBits=\"many\" />", "defaultKeyBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA\" defaultKeyBits=\"-1\" />", "defaultKeyBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA\" keyBytes=\"k\" />", "keyBytes")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"AES\" keyBits=\"b\" keyBytes=\"k\" />", "keyBits and keyBytes")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"AES\" />", "AES needs")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"AES\" defaultKeyBits=\"100\" />", "defaultKeyBits of AES must be 128, 192, 256")]
    [InlineData("<api type=\"T\" property=\"P\" algorithm=\"RSA\" keyBits=\"b\" />", "property has no parameters")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"SHA-2\" />", "hashBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"SHA-2\" hashBits=\"160\" />", "hashBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"SHA-1\" hashBits=\"512\" />", "hashBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"RSA\" hashBits=\"256\" />", "hashBits")]
    [InlineData("<api type=\"T\" method=\"M\" algorithm=\"SHA-1\" keyBits=\"b\" />", "key size")]
    [InlineData("<wrapper type=\"T\" />", "unknown element \"wrapper\"")]
    public void A_wrong_entry_is_an_error_on_its_line_and_the_others_still_count(string entry, string message)
    {
        var catalog = Parse($"<api type=\"Ok\" method=\"M\" algorithm=\"RSA\" />\n{entry}\n<api type=\"Ok2\" method=\"M\" algorithm=\"RSA\" />");

        var error = Assert.Single(catalog.Errors);
        Assert.Equal(3, error.Line);
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
        Assert.Equal([("Ok", 2), ("Ok2", 4)], catalog.Entries.Select(e => (e.Api.Type, e.Line)));
    }

    [Theory]
    [InlineData("", 1)]
    [InlineData("<pqcReadyCatalog version=\"1\">\n<api", 2)]
    [InlineData("\n<catalog version=\"1\" />", 2)]
    [InlineData("<pqcReadyCatalog />", 1)]
    [InlineData("<pqcReadyCatalog version=\"2\"><api type=\"T\" method=\"M\" algorithm=\"RSA\" /></pqcReadyCatalog>", 1)]
    [InlineData("<pqcReadyCatalog xmlns=\"urn:x\" version=\"1\" />", 1)]
    public void A_file_that_cannot_be_read_as_a_whole_gives_one_error_and_no_entries(string text, int line)
    {
        var catalog = UserCatalog.Parse(text);

        Assert.Equal(line, Assert.Single(catalog.Errors).Line);
        Assert.Empty(catalog.Entries);
    }

    // An analyzer parses this file in the IDE and in CI, so it must not expand entities or fetch anything.
    [Fact]
    public void A_document_type_is_refused()
    {
        var catalog = UserCatalog.Parse("<!DOCTYPE x [<!ENTITY t \"Acme.Keys\">]>\n<pqcReadyCatalog version=\"1\"><api type=\"&t;\" method=\"M\" algorithm=\"RSA\" /></pqcReadyCatalog>");

        Assert.Single(catalog.Errors);
        Assert.Empty(catalog.Entries);
    }

    [Fact]
    public void Comments_and_an_empty_catalog_are_fine()
    {
        var catalog = Parse("<!-- none yet -->");

        Assert.Empty(catalog.Errors);
        Assert.Empty(catalog.Entries);
    }
}
