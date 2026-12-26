<#import "main.ftl" as layout />

<@layout.mainLayout title="mock-oauth2-server" description="Device verification">
<div class="container">
    <section class="header">
        <h2 class="title">Mock OAuth2 Server Device Sign-in</h2>
    </section>
    <div class="docs-section" id="device">
        <div class="row">
            <div class="three columns">&nbsp;</div>
            <div class="six columns">
                <#if message??>
                <p>${message}</p>
                <#elseif username_required && !client_id??>
                <form method="get">
                    <label>
                        <input class="u-full-width" required type="text" name="user_code"
                               placeholder="Code shown on your device" autocomplete="off" autofocus="on">
                    </label>
                    <input class="button-primary" type="submit" value="Continue">
                </form>
                <#else>
                <#if client_id??>
                <p>Client <strong>${client_id}</strong> on a device is asking for access<#if scope?has_content> to <strong>${scope}</strong></#if>. Check that the device shows the code <strong>${user_code}</strong>.</p>
                </#if>
                <form method="post">
                    <label>
                        <input class="u-full-width" required type="text" name="user_code" value="${user_code!}"
                               placeholder="Code shown on your device" autocomplete="off">
                    </label>
                    <label>
                        <input class="u-full-width" <#if username_required>required</#if> type="text" name="username"
                               placeholder="Enter any user/subject" autofocus="on">
                    </label>
                    <label>
                        <textarea class="u-full-width claims" name="claims" rows="10"
                               placeholder="Optional claims JSON value"></textarea>
                    </label>
                    <button class="button-primary" type="submit" name="action" value="approve">Approve</button>
                    <button type="submit" name="action" value="deny" formnovalidate>Deny</button>
                </form>
                </#if>
            </div>
            <div class="three columns">&nbsp;</div>
        </div>
    </div>
</div>
</@layout.mainLayout>
