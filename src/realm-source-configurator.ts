import type { RealmConfigurationReader } from './realm-configuration-reader.js';
import { RealmSettings } from './realm-settings.js';
import type { SqlRealmConfigurations } from './sql-realm-configurations.js';
import { RealmSourceKind } from './tenant-idp-options.js';

/**
 * The runtime source configuration of realms: it builds a realm's settings from its persisted configuration document
 * (so a restart rebuilds its sources) and sets or removes one source on it live, without a configuration file or a
 * restart. A document is the realm's options object (`{ options: { <source>: { ... } } }`), the same shape a
 * configuration file carries; it is validated and its secret references resolved through the realm's secrets home by the
 * configuration reader (invalid input throws, so nothing is persisted). A realm with no document yet starts from the
 * default sources (local accounts), so configuring an upstream never silently drops the realm's local sign-in.
 */
export class RealmSourceConfigurator
{
    private static readonly OptionsField = 'options';

    public constructor(private readonly store: SqlRealmConfigurations, private readonly reader: RealmConfigurationReader)
    {
    }

    /** The settings of a realm's persisted runtime configuration, or undefined when it has none. */
    public async SettingsOf(realmId: string, displayName: string): Promise<RealmSettings | undefined>
    {
        const document = await this.store.Get(realmId);
        return document === undefined ? undefined : await this.BuildSettings(realmId, displayName, document);
    }

    /** Sets a source's settings on the realm (merging into its document), persisting only once the result is valid. */
    public async ConfigureSource(realmId: string, displayName: string, kind: RealmSourceKind, settings: Record<string, unknown>): Promise<RealmSettings>
    {
        const document = await this.Document(realmId);
        this.Options(document)[kind] = settings;
        return await this.Apply(realmId, displayName, document);
    }

    /** Removes a source from the realm, persisting only once the result is valid. */
    public async RemoveSource(realmId: string, displayName: string, kind: RealmSourceKind): Promise<RealmSettings>
    {
        const document = await this.Document(realmId);
        delete this.Options(document)[kind];
        return await this.Apply(realmId, displayName, document);
    }

    private async Apply(realmId: string, displayName: string, document: Record<string, unknown>): Promise<RealmSettings>
    {
        // Built (and so validated and its secrets resolved) before anything is written: invalid input leaves the realm as it was.
        const settings = await this.BuildSettings(realmId, displayName, document);
        await this.store.Put(realmId, document);
        return settings;
    }

    private async BuildSettings(realmId: string, displayName: string, document: Record<string, unknown>): Promise<RealmSettings>
    {
        const configuration = await this.reader.ReadDocument(realmId, displayName, document);
        return RealmSettings.From(realmId, displayName, configuration.Configuration);
    }

    /** The realm's document, or the default one (local accounts) when it has none, so a first source keeps local sign-in. */
    private async Document(realmId: string): Promise<Record<string, unknown>>
    {
        return (await this.store.Get(realmId)) ?? { [RealmSourceConfigurator.OptionsField]: { [RealmSourceKind.Local]: {} } };
    }

    private Options(document: Record<string, unknown>): Record<string, unknown>
    {
        const existing = document[RealmSourceConfigurator.OptionsField];
        if (typeof existing === 'object' && existing !== null && !Array.isArray(existing))
        {
            return existing as Record<string, unknown>;
        }
        const options: Record<string, unknown> = {};
        document[RealmSourceConfigurator.OptionsField] = options;
        return options;
    }
}

/** The source kinds a realm's sources are configured under (every realm identity source; the role-mapping source id). */
export class RealmSourceKinds
{
    private static readonly All: readonly string[] = Object.values(RealmSourceKind);

    /** The kind named, or undefined when the name is not a source kind. */
    public static Of(name: string): RealmSourceKind | undefined
    {
        return RealmSourceKinds.All.includes(name) ? name as RealmSourceKind : undefined;
    }
}
