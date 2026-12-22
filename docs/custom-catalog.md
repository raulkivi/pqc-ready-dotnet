Last changed: 2026-12-22 · Source: https://github.com/raulkivi/pqc-ready-dotnet

# Report your own crypto wrappers

A library of your own can hide an algorithm: the scan sees `Acme.Crypto.Keys.NewRsaKey(1024)` and does not know that it creates an RSA key.
A user catalog tells it. Each entry names one member and the algorithm behind it.

```xml
<pqcReadyCatalog version="1">
  <!-- 2048 bits when the caller gives no size -->
  <api type="Acme.Crypto.Keys" method="NewRsaKey" algorithm="RSA" keyBits="bits" defaultKeyBits="2048" />
  <api type="Acme.Crypto.LegacyCipher" constructor="true" algorithm="3DES" />
  <api type="Acme.Crypto.Hasher" method="Hash" algorithm="SHA-2" hashBits="256" />
  <api type="Acme.Crypto.AesBox" method="Encrypt" algorithm="AES" keyBytes="key" />
</pqcReadyCatalog>
```

With this file, `Keys.NewRsaKey("signing", 1024)` gives PQC001 and PQC010, `new LegacyCipher()` gives PQC014, `Hasher.Hash(data)` gives PQC011 and `AesBox.Encrypt(new byte[16], data)` gives PQC013.

## Use the file

Name the file `pqc-ready.catalog.xml`, or end its name with `.pqc-ready.catalog.xml`. One file can serve a whole solution.

- In the IDE and in the build, add it to each project, or once in `Directory.Build.props`:

  ```xml
  <ItemGroup>
    <AdditionalFiles Include="$(MSBuildThisFileDirectory)pqc-ready.catalog.xml" />
  </ItemGroup>
  ```

- In a `pqc-ready` scan, pass it with `--catalog`, also with `--from-sources`. The option is repeatable:

  ```sh
  pqc-ready scan src/LegacyApp --from-sources --framework net48 \
    --reference lib/Acme.Crypto.dll --catalog pqc-ready.catalog.xml
  ```

  A scan of a solution or project also reads the files that its projects list as `AdditionalFiles`. A file named both ways counts once.

The library must resolve: with `--from-sources`, pass its DLL with `--reference`.

## Attributes

| Attribute | Needed | Meaning |
|---|---|---|
| `type` | yes | Full type name. A nested type is `Acme.Outer+Inner`, a generic type ``Acme.Box`1``. |
| `method`, `property` or `constructor="true"` | exactly one | The member. A method or constructor entry covers all overloads. A property is reported where it is read. |
| `algorithm` | yes | A name from `pqc-ready catalog`, such as `RSA`, `ECDSA`, `AES`, `3DES` or `SHA-2`. |
| `keyBits` | no | Name of the `int` parameter that holds the key size in bits. |
| `keyBytes` | no | Block ciphers: name of the parameter that holds the key as bytes. |
| `defaultKeyBits` | no | Key size of a property, or of an overload without the `keyBits` or `keyBytes` parameter. |
| `hashBits` | for SHA-2 and SHA-3 | Output size of the hash. |

AES needs one of the three key size attributes, because AES-256 is approved and the entry could not give a finding without a size.

A size is read only when it is a constant in the call. Otherwise the size is unknown and gives no finding, and the algorithm is still reported.

## What an entry cannot do

- It cannot change a classification, a minimum size or a citation. Those come from the published policies.
- It cannot change or remove a built-in API. An entry for one, such as `RSA.Create`, has no effect.

## Results

- The Markdown report lists these findings again under "Found through your catalog".
- In the CBOM, `pqc:finding.<n>.source` is `user-catalog` when at least one occurrence of that finding comes from an entry.
- When the source of the wrapper is scanned too, the algorithm is reported inside the wrapper and at each call.

## Mistakes in the file

| Where | What happens |
|---|---|
| IDE and build | [PQC900](rules/PQC900.md) on the line of the entry. The other entries still count. |
| `--catalog` | A missing file or a wrong entry stops the scan with exit code 3. |
| After a `--catalog` scan | A warning for each entry whose type is in no scanned project, or whose member or parameter does not exist. |

## Limits

- A wrapper that takes the algorithm as a name, such as `Create("RSA")`, cannot be described by its argument.
- An entry for an interface member covers calls through the interface, not calls through a class that implements it. Add an entry for the class.
- An entry for a static member must name the type that declares it.
- An entry has no curve and no post-quantum parameter set, so PQC012 does not apply, and PQC021 applies only to SLH-DSA.
