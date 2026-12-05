package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @get:Rule
    val composeTestRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun `read app name from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("NetLens", appName)
    }

    @Test
    fun `navigate across traffic apps stats and settings tabs`() {
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("vpn_toggle_button").assertIsDisplayed()

        composeTestRule.onNodeWithTag("nav_apps").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("no_app_card"))
        composeTestRule.onNodeWithTag("no_app_capture_switch").assertIsDisplayed()

        composeTestRule.onNodeWithTag("nav_stats").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("stats_list").performScrollToNode(hasTestTag("stats_export_card"))
        composeTestRule.onNodeWithTag("export_pcap_button").assertIsDisplayed()
        composeTestRule.onNodeWithTag("open_saved_export_button").assertIsDisplayed()

        composeTestRule.onNodeWithTag("nav_settings").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("dark_theme_switch").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithTag("redact_credentials_switch").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("settings_tab_1").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("web_server_toggle_button").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("settings_tab_2").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("tls_mitm_switch").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithTag("open_saved_ca_button").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("settings_tab_3").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("support_kofi_button").performScrollTo().assertIsDisplayed()
    }
}
